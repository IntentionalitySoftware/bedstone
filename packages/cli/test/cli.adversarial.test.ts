import { chmod, mkdtemp, mkdir, readdir, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  fetchAndVerifyRemoteRepo,
  runCli,
  submitRemoteArtifact,
  type CliIo,
} from "../src/index.js";

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createOfflineIo(cwd: string, initialNow = 1767000000000): {
  io: Partial<CliIo>;
  setNow: (ms: number) => void;
} {
  let current = initialNow;
  return {
    setNow(ms: number) {
      current = ms;
    },
    io: {
      cwd,
      env: {},
      now: () => {
        current += 1000;
        return current;
      },
      fetch: (async () => {
        throw new Error("UNEXPECTED NETWORK CALL");
      }) as typeof globalThis.fetch,
    },
  };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe("@bedstone/cli adversarial & tamper tests", () => {
  it("fails bedstone verify --json with DigestMismatch on tampered bundle blob byte and tampered JCS key order", async () => {
    const root = await makeTempDir("bedstone-cli-tamper-");
    const repoDir = join(root, "repo");
    const seedDir = join(root, "seed");
    await mkdir(repoDir, { recursive: true });
    await mkdir(seedDir, { recursive: true });
    await writeFile(join(seedDir, "canon.md"), "authoritative canon\n", "utf8");

    const { io } = createOfflineIo(root);
    const initRes = await runCli(
      ["init", "--dir", repoDir, "--initial-dir", seedDir, "--json"],
      io,
    );
    expect(initRes.exitCode).toBe(0);

    const bundlePath = join(root, "valid.ndjson");
    const expRes = await runCli(
      ["export", "--dir", repoDir, "--out", bundlePath, "--json"],
      io,
    );
    expect(expRes.exitCode).toBe(0);
    const validRaw = await readFile(bundlePath, "utf8");
    const lines = validRaw.trimEnd().split("\n");

    // 1. Tamper a byte inside the blob record's bytes_b64u
    const blobLineIdx = lines.findIndex((l) => l.includes('"type":"blob"'));
    expect(blobLineIdx).toBeGreaterThan(0);
    const blobObj = JSON.parse(lines[blobLineIdx]!);
    const origB64: string = blobObj.bytes_b64u;
    const flipped = (origB64[0] === "A" ? "B" : "A") + origB64.slice(1);
    const tamperedBlobLines = [...lines];
    tamperedBlobLines[blobLineIdx] = lines[blobLineIdx]!.replace(origB64, flipped);
    const tamperedBlobPath = join(root, "tampered-blob.ndjson");
    await writeFile(tamperedBlobPath, tamperedBlobLines.join("\n") + "\n", "utf8");

    const vBlob = await runCli(["verify", tamperedBlobPath, "--json"], io);
    expect(vBlob.exitCode).not.toBe(0);
    const vBlobJson = JSON.parse(vBlob.stdout);
    expect(vBlobJson.ok).toBe(false);
    expect(vBlobJson.error.code).toBe("DigestMismatch");

    // 2. Tamper JCS key order on artifact line (non-canonical JSON order)
    const artObj = JSON.parse(lines[1]!);
    const reordered = JSON.stringify({
      type: artObj.type,
      manifest: artObj.manifest,
      digest: artObj.digest,
    });
    expect(reordered).not.toBe(lines[1]);
    const tamperedOrderLines = [...lines];
    tamperedOrderLines[1] = reordered;
    const tamperedOrderPath = join(root, "tampered-order.ndjson");
    await writeFile(tamperedOrderPath, tamperedOrderLines.join("\n") + "\n", "utf8");

    const vOrder = await runCli(["verify", tamperedOrderPath, "--json"], io);
    expect(vOrder.exitCode).not.toBe(0);
    const vOrderJson = JSON.parse(vOrder.stdout);
    expect(vOrderJson.ok).toBe(false);
    expect(vOrderJson.error.code).toBe("DigestMismatch");

    // 3. Tamper local .bedstone/blobs/<sha256> directly on disk
    const blobsDir = join(repoDir, ".bedstone", "blobs");
    const blobFiles = await readdir(blobsDir);
    expect(blobFiles.length).toBe(1);
    await writeFile(join(blobsDir, blobFiles[0]!), "tampered bytes!\n", "utf8");

    const vLocal = await runCli(["verify", repoDir, "--json"], io);
    expect(vLocal.exitCode).not.toBe(0);
    expect(JSON.parse(vLocal.stdout).error.code).toBe("DigestMismatch");
  });

  it("refuses stage-only key promote with InsufficientRole, agent self-elevation with SelfAuthorization, and competing stage with HeadMismatch", async () => {
    const root = await makeTempDir("bedstone-cli-adv-");
    const repoDir = join(root, "repo");
    const dirA = join(root, "attempt-a");
    const dirB = join(root, "attempt-b");
    await mkdir(repoDir, { recursive: true });
    await mkdir(dirA, { recursive: true });
    await mkdir(dirB, { recursive: true });

    const { io } = createOfflineIo(root);

    await runCli(["init", "--dir", repoDir, "--key-id", "founder", "--json"], io);

    // Admit two stage-only agents
    await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "agent-a",
        "--roles",
        "stage",
        "--generate",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "agent-b",
        "--roles",
        "stage",
        "--generate",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );

    // Both agents stage competing updates against the same main head
    await writeFile(join(dirA, "spec.md"), "# Attempt A\n", "utf8");
    await writeFile(join(dirB, "spec.md"), "# Attempt B\n", "utf8");

    const sA = await runCli(
      [
        "stage",
        "--dir",
        repoDir,
        "--from",
        dirA,
        "--stage-id",
        "attempt-a",
        "--key",
        "agent-a",
        "--json",
      ],
      io,
    );
    expect(sA.exitCode).toBe(0);
    const stageADigest: string = JSON.parse(sA.stdout).stageDigest;

    const sB = await runCli(
      [
        "stage",
        "--dir",
        repoDir,
        "--from",
        dirB,
        "--stage-id",
        "attempt-b",
        "--key",
        "agent-b",
        "--json",
      ],
      io,
    );
    expect(sB.exitCode).toBe(0);
    const stageBDigest: string = JSON.parse(sB.stdout).stageDigest;

    // 1. Stage-only key attempting promote -> InsufficientRole
    const roguePromote = await runCli(
      [
        "promote",
        stageADigest,
        "--dir",
        repoDir,
        "--key",
        "agent-a",
        "--json",
      ],
      io,
    );
    expect(roguePromote.exitCode).toBe(1);
    expect(JSON.parse(roguePromote.stdout).error.code).toBe("InsufficientRole");

    // 2. Stage-only key attempting to elevate itself to promoter -> SelfAuthorization
    const selfAuth = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "agent-a",
        "--roles",
        "promoter",
        "--key",
        "agent-a",
        "--json",
      ],
      io,
    );
    expect(selfAuth.exitCode).toBe(1);
    expect(JSON.parse(selfAuth.stdout).error.code).toBe("SelfAuthorization");

    // 3. Founder promotes attempt-a -> succeeds
    const goodPromote = await runCli(
      [
        "promote",
        stageADigest,
        "--dir",
        repoDir,
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(goodPromote.exitCode).toBe(0);

    // 4. Competing stage attempt-b now fails CAS with HeadMismatch
    const stalePromote = await runCli(
      [
        "promote",
        stageBDigest,
        "--dir",
        repoDir,
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(stalePromote.exitCode).toBe(1);
    expect(JSON.parse(stalePromote.stdout).error.code).toBe("HeadMismatch");

    // Repository remains completely clean and verifiable
    const ver = await runCli(["verify", repoDir, "--json"], io);
    expect(ver.exitCode).toBe(0);
    expect(JSON.parse(ver.stdout).verified).toBe(true);
  });

  it("enforces KeyRevoked, KeyExpired, and QuorumNotMet while preserving historical artifacts signed before revocation", async () => {
    const root = await makeTempDir("bedstone-cli-v4v6-");
    const repoDir = join(root, "repo");
    const workDir = join(root, "work");
    await mkdir(repoDir, { recursive: true });
    await mkdir(workDir, { recursive: true });
    await writeFile(join(workDir, "a.txt"), "v1\n", "utf8");

    const { io, setNow } = createOfflineIo(root, 1767000000000);
    await runCli(["init", "--dir", repoDir, "--key-id", "founder", "--json"], io);

    // Admit ephemeral key valid until 1767000050000
    await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "temp-agent",
        "--roles",
        "stage",
        "--not-before",
        "1767000000000",
        "--not-after",
        "1767000050000",
        "--generate",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );

    // Valid stage before expiry & revocation
    const okStage = await runCli(
      ["stage", "--dir", repoDir, "--from", workDir, "--key", "temp-agent", "--json"],
      io,
    );
    expect(okStage.exitCode).toBe(0);

    // Advance past notAfter -> KeyExpired
    setNow(1767000090000);
    const expStage = await runCli(
      ["stage", "--dir", repoDir, "--from", workDir, "--key", "temp-agent", "--json"],
      io,
    );
    expect(expStage.exitCode).toBe(1);
    expect(JSON.parse(expStage.stdout).error.code).toBe("KeyExpired");

    // Revoke key and verify historical stage still verifies while new stage gets KeyRevoked
    setNow(1767000020000);
    const revRes = await runCli(
      [
        "policy",
        "revoke",
        "--dir",
        repoDir,
        "--key-id",
        "temp-agent",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(revRes.exitCode).toBe(0);

    const revStage = await runCli(
      ["stage", "--dir", repoDir, "--from", workDir, "--key", "temp-agent", "--json"],
      io,
    );
    expect(revStage.exitCode).toBe(1);
    expect(JSON.parse(revStage.stdout).error.code).toBe("KeyRevoked");

    // Historical repo still passes full offline verification!
    const ver = await runCli(["verify", repoDir, "--json"], io);
    expect(ver.exitCode).toBe(0);
    expect(JSON.parse(ver.stdout).verified).toBe(true);

    // Quorum k=2 rejected with duplicate signer IDs -> QuorumNotMet
    await runCli(
      [
        "policy",
        "quorum",
        "--dir",
        repoDir,
        "--k",
        "2",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    const stageDigest = JSON.parse(okStage.stdout).stageDigest;
    const dupQuorum = await runCli(
      [
        "promote",
        stageDigest,
        "--dir",
        repoDir,
        "--key",
        "founder",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(dupQuorum.exitCode).toBe(1);
    // Note: base_commit also advanced due to policy updates on main, so stage fresh against current main first
    const freshStage = await runCli(
      ["stage", "--dir", repoDir, "--from", workDir, "--key", "founder", "--json"],
      io,
    );
    expect(freshStage.exitCode).toBe(0);
    const freshDigest = JSON.parse(freshStage.stdout).stageDigest;
    const dupQuorumFresh = await runCli(
      [
        "promote",
        freshDigest,
        "--dir",
        repoDir,
        "--key",
        "founder",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(dupQuorumFresh.exitCode).toBe(1);
    expect(JSON.parse(dupQuorumFresh.stdout).error.code).toBe("QuorumNotMet");
    expect(dupQuorum.exitCode).toBe(1);
  });

  it("verifies short-lived 1-hour agent key offline 10 days after expiry via bedstone verify, rejects invalid --allowed-origin, and supports --jwk Ed25519 keys", async () => {
    const root = await makeTempDir("bedstone-cli-shortlived-");
    const repoDir = join(root, "repo");
    const stageDir = join(root, "stage");
    await mkdir(repoDir, { recursive: true });
    await mkdir(stageDir, { recursive: true });
    await writeFile(join(stageDir, "spec.md"), "# Short-lived proposal\n", "utf8");

    const T0 = 1_767_000_000_000;
    const ONE_HOUR = 3_600_000;
    const TEN_DAYS = 10 * 86_400_000;
    const { io, setNow } = createOfflineIo(root, T0);

    // Reject disallowed --allowed-origin mismatching --rp-id
    const badInit = await runCli(
      [
        "init",
        "--dir",
        repoDir,
        "--rp-id",
        "bedstone.dev",
        "--allowed-origin",
        "https://evil.example",
        "--json",
      ],
      io,
    );
    expect(badInit.exitCode).toBe(1);
    expect(JSON.parse(badInit.stdout).error.code).toBe("InvalidManifest");

    // Valid init with explicit --allowed-origin and --jwk
    const okInit = await runCli(
      [
        "init",
        "--dir",
        repoDir,
        "--rp-id",
        "bedstone.dev",
        "--allowed-origin",
        "https://bedstone.dev",
        "--allowed-origin",
        "https://app.bedstone.dev",
        "--jwk",
        "--key-id",
        "founder",
        "--json",
      ],
      io,
    );
    expect(okInit.exitCode).toBe(0);
    const okInitJson = JSON.parse(okInit.stdout);
    expect(okInitJson.allowedOrigins).toEqual([
      "https://bedstone.dev",
      "https://app.bedstone.dev",
    ]);
    expect(okInitJson.publicKey.kty).toBe("OKP");
    expect(okInitJson.publicKey.crv).toBe("Ed25519");

    // Admit 1-hour short-lived agent key in JWK format
    const notAfter = T0 + ONE_HOUR;
    const admit = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "ephemeral-1h",
        "--roles",
        "stage",
        "--not-before",
        String(T0),
        "--not-after",
        String(notAfter),
        "--jwk",
        "--generate",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(admit.exitCode).toBe(0);

    // Stage and promote inside the 1-hour window
    const st = await runCli(
      [
        "stage",
        "--dir",
        repoDir,
        "--from",
        stageDir,
        "--key",
        "ephemeral-1h",
        "--json",
      ],
      io,
    );
    expect(st.exitCode).toBe(0);
    const stageDigest: string = JSON.parse(st.stdout).stageDigest;

    const promo = await runCli(
      ["promote", stageDigest, "--dir", repoDir, "--key", "founder", "--json"],
      io,
    );
    expect(promo.exitCode).toBe(0);

    const bundlePath = join(root, "historical.ndjson");
    const exp = await runCli(
      ["export", "--dir", repoDir, "--out", bundlePath, "--json"],
      io,
    );
    expect(exp.exitCode).toBe(0);

    // Advance clock to notAfter + 10 days!
    setNow(notAfter + TEN_DAYS);

    // Offline bedstone verify MUST STILL PASS 10 days after agent key expired!
    const verOffline = await runCli(["verify", bundlePath, "--json"], io);
    expect(verOffline.exitCode).toBe(0);
    expect(JSON.parse(verOffline.stdout).verified).toBe(true);

    // New stage signed by expired agent key after notAfter fails with KeyExpired
    const lateStage = await runCli(
      [
        "stage",
        "--dir",
        repoDir,
        "--from",
        stageDir,
        "--key",
        "ephemeral-1h",
        "--json",
      ],
      io,
    );
    expect(lateStage.exitCode).toBe(1);
    expect(JSON.parse(lateStage.stdout).error.code).toBe("KeyExpired");
  });

  it("L-9: bedstone verify --enforce-clock checks key windows without turning on live requireActivePolicyHead for historical bundles", async () => {
    const root = await makeTempDir("bedstone-cli-l9-");
    const repoDir = join(root, "repo");
    const BASE_TIME = 1_767_500_000_000;
    let currentTime = BASE_TIME;
    const baseIo = createOfflineIo(root, BASE_TIME).io;
    const io: Partial<CliIo> = {
      ...baseIo,
      now: () => currentTime,
    };

    const initRes = await runCli(
      [
        "init",
        "--dir",
        repoDir,
        "--rp-id",
        "bedstone.dev",
        "--allowed-origin",
        "https://bedstone.dev",
        "--key-id",
        "founder",
        "--json",
      ],
      io,
    );
    expect(initRes.exitCode).toBe(0);
    const inceptionDigest: string = JSON.parse(initRes.stdout).inceptionDigest;

    // Advance active policy head to P1 by admitting an ephemeral key expiring at BASE_TIME + 60_000
    currentTime = BASE_TIME + 1_000;
    const notAfter = BASE_TIME + 60_000;
    expect(
      (
        await runCli(
          [
            "policy",
            "admit",
            "--dir",
            repoDir,
            "--key-id",
            "temp-note-writer",
            "--roles",
            "contributor",
            "--not-before",
            String(BASE_TIME),
            "--not-after",
            String(notAfter),
            "--generate",
            "--key",
            "founder",
            "--json",
          ],
          io,
        )
      ).exitCode,
    ).toBe(0);

    // Append a valid historical note explicitly pinned to older inception policy (P0) after P1 became active
    currentTime = BASE_TIME + 2_000;
    expect(
      (
        await runCli(
          [
            "notes",
            "add",
            "--dir",
            repoDir,
            "--body",
            "historical note pinned to inception policy",
            "--policy-ref",
            inceptionDigest,
            "--key",
            "founder",
            "--json",
          ],
          io,
        )
      ).exitCode,
    ).toBe(0);

    // Append a second note signed by temp-note-writer under P1
    currentTime = BASE_TIME + 3_000;
    expect(
      (
        await runCli(
          [
            "notes",
            "add",
            "--dir",
            repoDir,
            "--body",
            "note under policy P1",
            "--key",
            "temp-note-writer",
            "--json",
          ],
          io,
        )
      ).exitCode,
    ).toBe(0);

    const bundlePath = join(root, "hist.ndjson");
    expect(
      (
        await runCli(
          ["export", "--dir", repoDir, "--out", bundlePath, "--json"],
          io,
        )
      ).exitCode,
    ).toBe(0);

    // Within temp-note-writer's validity window, --enforce-clock MUST SUCCEED even though note 1 is pinned to P0!
    currentTime = BASE_TIME + 10_000;
    const verClockOk = await runCli(
      ["verify", bundlePath, "--enforce-clock", "--json"],
      io,
    );
    expect(verClockOk.exitCode).toBe(0);
    expect(JSON.parse(verClockOk.stdout).verified).toBe(true);

    // Past temp-note-writer's notAfter, --enforce-clock MUST REJECT with KeyExpired
    currentTime = notAfter + 10_000;
    const verClockExpired = await runCli(
      ["verify", bundlePath, "--enforce-clock", "--json"],
      io,
    );
    expect(verClockExpired.exitCode).toBe(1);
    expect(JSON.parse(verClockExpired.stdout).error.code).toBe("KeyExpired");

    // Opt-in --require-active-policy-head rejects historical P0 note with BindingMismatch
    currentTime = BASE_TIME + 10_000;
    const verStrictHead = await runCli(
      [
        "verify",
        bundlePath,
        "--enforce-clock",
        "--require-active-policy-head",
        "--json",
      ],
      io,
    );
    expect(verStrictHead.exitCode).toBe(1);
    expect(JSON.parse(verStrictHead.stdout).error.code).toBe("BindingMismatch");
  });

  it("R3-L-1 (inverted POC-CLI-KEY-SYMLINK): keygen --force rejects live and dangling output symlinks without modifying or chmodding target", async () => {
    const root = await makeTempDir("bedstone-cli-r3-l1-");
    const { io } = createOfflineIo(root);

    // 1. Live symlink target
    const target = join(root, "target.txt");
    const link = join(root, "new-key.json");
    await writeFile(target, "ORIGINAL_NON_KEY_DATA\n", "utf8");
    await chmod(target, 0o644);
    await symlink(target, link);

    const resLive = await runCli(
      ["keygen", "--key-id", "attacker-controlled", "--out", link, "--force", "--json"],
      io,
    );
    expect(resLive.exitCode).toBe(1);
    const liveJson = JSON.parse(resLive.stdout);
    expect(liveJson.ok).toBe(false);
    expect(liveJson.error.code).toBe("InvalidManifest");
    expect(liveJson.error.message.toLowerCase()).toContain("symlink");

    // Target bytes and permissions must remain untouched
    expect(await readFile(target, "utf8")).toBe("ORIGINAL_NON_KEY_DATA\n");
    expect((await stat(target)).mode & 0o777).toBe(0o644);

    // 2. Dangling symlink target
    const missingTarget = join(root, "does-not-exist.txt");
    const danglingLink = join(root, "dangling-key.json");
    await symlink(missingTarget, danglingLink);

    const resDangling = await runCli(
      ["keygen", "--key-id", "attacker-dangling", "--out", danglingLink, "--force", "--json"],
      io,
    );
    expect(resDangling.exitCode).toBe(1);
    expect(JSON.parse(resDangling.stdout).error.code).toBe("InvalidManifest");
    await expect(stat(missingTarget)).rejects.toThrow();

    // 3. Regular file overwrite with --force still works and preserves 0600 mode
    const regularOut = join(root, "regular-key.json");
    await writeFile(regularOut, "old", "utf8");
    await chmod(regularOut, 0o644);
    const resRegular = await runCli(
      ["keygen", "--key-id", "legit-key", "--out", regularOut, "--force", "--json"],
      io,
    );
    expect(resRegular.exitCode).toBe(0);
    expect((await stat(regularOut)).mode & 0o777).toBe(0o600);
  });

  it("R3-L-2 (inverted POC-CLI-REMOTE): rejects unsafe remote URL schemes, non-loopback http, credentials, and fragments before fetch while building clean pathname endpoints", async () => {
    const root = await makeTempDir("bedstone-cli-r3-l2-");
    const capturedUrls: string[] = [];
    const captureFetch: typeof fetch = async (url) => {
      capturedUrls.push(String(url));
      return new Response("not-a-bundle", { status: 500 });
    };
    const cliIo: CliIo = {
      cwd: root,
      env: {},
      now: () => 1_767_000_000_000,
      fetch: captureFetch,
      readStdin: async () => "",
    };

    const rejectedUrls = [
      "file:///etc/bedstone-remote",
      "ftp://127.0.0.1/remote",
      "http://example.com/repos/x",
      "http://10.0.0.5:8787/repos/x",
      "https://user:pass@bedstone.dev/repos/x",
      "https://bedstone.dev/repos/x#frag",
      "https://bedstone.dev/repos/x?foo=bar#frag",
      "not a url",
    ];

    for (const url of rejectedUrls) {
      const fetchRes = await fetchAndVerifyRemoteRepo({ url }, cliIo);
      expect(fetchRes.ok).toBe(false);
      if (!fetchRes.ok) expect(fetchRes.error.code).toBe("InvalidManifest");

      const submitRes = await submitRemoteArtifact(
        { url, token: "tok" },
        {} as never,
        undefined,
        cliIo,
      );
      expect(submitRes.ok).toBe(false);
      if (!submitRes.ok) expect(submitRes.error.code).toBe("InvalidManifest");
    }
    // Zero network requests must have been attempted for any rejected URL
    expect(capturedUrls).toHaveLength(0);

    // Valid HTTPS and loopback HTTP URLs construct exact clean pathname endpoints
    const allowedCases: Array<[string, string, string]> = [
      ["https://bedstone.dev/repos/x", "https://bedstone.dev/repos/x/bundle", "https://bedstone.dev/repos/x/artifacts"],
      ["https://bedstone.dev/repos/x/", "https://bedstone.dev/repos/x/bundle", "https://bedstone.dev/repos/x/artifacts"],
      ["http://localhost:8787/repos/x", "http://localhost:8787/repos/x/bundle", "http://localhost:8787/repos/x/artifacts"],
      ["http://127.0.0.1:8787/repos/x", "http://127.0.0.1:8787/repos/x/bundle", "http://127.0.0.1:8787/repos/x/artifacts"],
      ["http://[::1]:8787/repos/x", "http://[::1]:8787/repos/x/bundle", "http://[::1]:8787/repos/x/artifacts"],
      ["http://127.0.0.1:8787/repos/x?redirect=/other", "http://127.0.0.1:8787/repos/x/bundle?redirect=/other", "http://127.0.0.1:8787/repos/x/artifacts?redirect=/other"],
      ["https://bedstone.dev/repos/x?foo=bar", "https://bedstone.dev/repos/x/bundle?foo=bar", "https://bedstone.dev/repos/x/artifacts?foo=bar"],
      ["https://bedstone.dev/repos/x?", "https://bedstone.dev/repos/x/bundle", "https://bedstone.dev/repos/x/artifacts"],
    ];
    for (const [base, expectedBundle, expectedArtifacts] of allowedCases) {
      capturedUrls.length = 0;
      await fetchAndVerifyRemoteRepo({ url: base }, cliIo);
      await submitRemoteArtifact({ url: base, token: "tok" }, {} as never, undefined, cliIo);
      expect(capturedUrls).toEqual([expectedBundle, expectedArtifacts]);
    }
  });

  it("R3-M-3 & R3-M-4 (inverts POC-CLI-SCAN-SYMLINK & POC-CLI-KEY-SYMLINK): rejects symlinks on stage --file, stage --from, init --initial-dir, init .bedstone/.bedstone/keys, and export --out", async () => {
    const root = await makeTempDir("bedstone-r3-m3-m4-");
    const repo = join(root, "repo");
    const work = join(root, "work");
    const secretDir = join(root, "secrets");
    await mkdir(repo, { recursive: true });
    await mkdir(work, { recursive: true });
    await mkdir(secretDir, { recursive: true });

    const secret = "DO_NOT_STAGE_SECRET_R3";
    await writeFile(join(work, "public.txt"), "public\n");
    await writeFile(join(secretDir, "secret.txt"), secret + "\n");
    await symlink(join(secretDir, "secret.txt"), join(work, "password.txt"));
    await symlink(secretDir, join(root, "linked-secrets"));

    const { io } = createOfflineIo(root);
    expect((await runCli(["init", "--dir", repo, "--key-id", "founder", "--json"], io)).exitCode).toBe(0);

    // stage --file <symlink> -> rejected with InvalidManifest
    const stageFile = await runCli(
      ["stage", "--dir", repo, "--file", "password.txt", "--key", "founder", "--json"],
      { ...io, cwd: work },
    );
    expect(stageFile.exitCode).toBe(1);
    expect((stageFile.json as { error?: { code?: string } })?.error?.code).toBe("InvalidManifest");

    // stage --from <symlink-dir> -> rejected with InvalidManifest
    const stageFrom = await runCli(
      ["stage", "--dir", repo, "--from", join(root, "linked-secrets"), "--key", "founder", "--json"],
      io,
    );
    expect(stageFrom.exitCode).toBe(1);
    expect((stageFrom.json as { error?: { code?: string } })?.error?.code).toBe("InvalidManifest");

    // init --initial-dir <symlink-dir> -> rejected with InvalidManifest
    const initDirLink = await runCli(
      ["init", "--dir", join(root, "repo-init-link"), "--initial-dir", join(root, "linked-secrets"), "--key-id", "founder", "--json"],
      io,
    );
    expect(initDirLink.exitCode).toBe(1);
    expect((initDirLink.json as { error?: { code?: string } })?.error?.code).toBe("InvalidManifest");

    // Control: stage --from real dir skips nested symlinks and succeeds
    const stageControl = await runCli(
      ["stage", "--dir", repo, "--from", work, "--key", "founder", "--json"],
      io,
    );
    expect(stageControl.exitCode).toBe(0);

    // init with pre-planted .bedstone/keys/founder.json symlink -> rejected, target untouched & mode unchanged
    const repoLinkKey = join(root, "repo-link-key");
    await mkdir(join(repoLinkKey, ".bedstone", "keys"), { recursive: true });
    const targetFile = join(root, "authorized_keys");
    await writeFile(targetFile, "ORIGINAL_TARGET_DATA\n");
    await chmod(targetFile, 0o644);
    await symlink(targetFile, join(repoLinkKey, ".bedstone", "keys", "founder.json"));

    const initKeyLink = await runCli(["init", "--dir", repoLinkKey, "--key-id", "founder", "--json"], io);
    expect(initKeyLink.exitCode).toBe(1);
    expect((initKeyLink.json as { error?: { code?: string } })?.error?.code).toBe("InvalidManifest");
    expect(await readFile(targetFile, "utf8")).toBe("ORIGINAL_TARGET_DATA\n");
    expect((await stat(targetFile)).mode & 0o777).toBe(0o644);

    // init with pre-planted .bedstone/keys directory symlink -> rejected
    const repoLinkKeysDir = join(root, "repo-link-keysdir");
    await mkdir(join(repoLinkKeysDir, ".bedstone"), { recursive: true });
    await symlink(secretDir, join(repoLinkKeysDir, ".bedstone", "keys"));
    const initKeysDirLink = await runCli(["init", "--dir", repoLinkKeysDir, "--key-id", "founder", "--json"], io);
    expect(initKeysDirLink.exitCode).toBe(1);
    expect((initKeysDirLink.json as { error?: { code?: string } })?.error?.code).toBe("InvalidManifest");

    // init with pre-planted .bedstone directory symlink -> rejected
    const repoLinkDotBedstone = join(root, "repo-link-dotbedstone");
    await mkdir(repoLinkDotBedstone, { recursive: true });
    await symlink(secretDir, join(repoLinkDotBedstone, ".bedstone"));
    const initDotLink = await runCli(["init", "--dir", repoLinkDotBedstone, "--key-id", "founder", "--json"], io);
    expect(initDotLink.exitCode).toBe(1);
    expect((initDotLink.json as { error?: { code?: string } })?.error?.code).toBe("InvalidManifest");

    // export --out <symlink> -> rejected, target untouched
    const exportTarget = join(root, "export-target.txt");
    await writeFile(exportTarget, "ORIGINAL_EXPORT_TARGET\n");
    const exportLink = join(root, "bundle-link.ndjson");
    await symlink(exportTarget, exportLink);
    const expRes = await runCli(["export", "--dir", repo, "--out", exportLink, "--json"], io);
    expect(expRes.exitCode).toBe(1);
    expect((expRes.json as { error?: { code?: string } })?.error?.code).toBe("InvalidManifest");
    expect(await readFile(exportTarget, "utf8")).toBe("ORIGINAL_EXPORT_TARGET\n");
  });

  it("R3-L-3 (inverts POC-CLI-TOFU): supports global --expected-id pinning across --remote read and write commands, rejecting hostile substitution with DigestMismatch", async () => {
    const root = await makeTempDir("bedstone-r3-l3-pin-");
    const { io } = createOfflineIo(root);
    for (const name of ["wanted", "attacker"]) {
      expect((await runCli(["init", "--dir", join(root, name), "--key-id", "founder", "--json"], io)).exitCode).toBe(0);
    }
    await runCli(["export", "--dir", join(root, "wanted"), "--out", join(root, "wanted.ndjson"), "--json"], io);
    await runCli(["export", "--dir", join(root, "attacker"), "--out", join(root, "attacker.ndjson"), "--json"], io);

    const wantedId = (
      (await runCli(["inspect", "--dir", join(root, "wanted"), "--json"], io)).json as { bedstoneId: string }
    ).bedstoneId;
    const wantedBundle = await readFile(join(root, "wanted.ndjson"), "utf8");
    const attackerBundle = await readFile(join(root, "attacker.ndjson"), "utf8");
    await writeFile(join(root, "file.txt"), "hello\n");

    const hostileFetch: typeof fetch = async () => new Response(attackerBundle, { status: 200 });
    const honestFetch: typeof fetch = async () => new Response(wantedBundle, { status: 200 });
    const remoteUrl = "https://untrusted.invalid/repos/wanted";

    const readCmds: string[][] = [
      ["inspect", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
      ["log", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
      ["diff", "main", "main", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
      ["files", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
      ["tickets", "list", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
      ["notes", "list", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
      ["alerts", "list", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
      ["policy", "show", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
      ["export", "--remote", remoteUrl, "--expected-id", wantedId, "--json"],
    ];

    for (const cmd of readCmds) {
      const bad = await runCli(cmd, { ...io, fetch: hostileFetch });
      expect(bad.exitCode, cmd[0]).toBe(1);
      expect((bad.json as { error?: { code?: string } })?.error?.code, cmd[0]).toBe("DigestMismatch");

      const good = await runCli(cmd, { ...io, fetch: honestFetch });
      expect(good.exitCode, `honest ${cmd[0]}`).toBe(0);
    }

    // Write commands (stage, promote) also reject hostile remote substitution before signing/posting
    const badStage = await runCli(
      ["stage", "--remote", remoteUrl, "--expected-id", wantedId, "--file", "file.txt", "--key", join(root, "wanted", ".bedstone", "keys", "founder.json"), "--json"],
      { ...io, fetch: hostileFetch },
    );
    expect(badStage.exitCode).toBe(1);
    expect((badStage.json as { error?: { code?: string } })?.error?.code).toBe("DigestMismatch");

    const badPromote = await runCli(
      ["promote", "--remote", remoteUrl, "--expected-id", wantedId, "--stage", "0".repeat(64), "--key", join(root, "wanted", ".bedstone", "keys", "founder.json"), "--json"],
      { ...io, fetch: hostileFetch },
    );
    expect(badPromote.exitCode).toBe(1);
    expect((badPromote.json as { error?: { code?: string } })?.error?.code).toBe("DigestMismatch");
  });

  it("R3-L-5 (inverts POC-CLI-POLICY-REF): CLI policy revoke/quorum and promote default cleanly after policy moves onto ref policy", async () => {
    const root = await makeTempDir("bedstone-r3-l5-policy-");
    const repo = join(root, "repo");
    const seed = join(root, "seed");
    await mkdir(seed, { recursive: true });
    await writeFile(join(seed, "canon.md"), "canon\n");
    await writeFile(join(root, "new1.txt"), "one\n");
    await writeFile(join(root, "new2.txt"), "two\n");

    let now = 1_767_000_000_000;
    const c = (args: string[]) => runCli(args, { cwd: root, env: {}, now: () => (now += 1000) });

    expect((await c(["init", "--dir", repo, "--initial-dir", seed, "--key-id", "founder", "--json"])).exitCode).toBe(0);
    const st1 = (await c(["stage", "--dir", repo, "--file", "new1.txt", "--key", "founder", "--json"])).json as { stageDigest: string };
    expect((await c(["promote", "--dir", repo, "--stage", st1.stageDigest, "--key", "founder", "--json"])).exitCode).toBe(0);

    const bobKey = (await c(["keygen", "--key-id", "bob", "--dir", repo, "--json"])).json as { publicKey: string };
    const admit = await c([
      "policy", "admit", "--dir", repo, "--key-id", "bob", "--public-key", bobKey.publicKey,
      "--roles", "contributor", "--ref", "policy", "--key", "founder", "--json",
    ]);
    expect(admit.exitCode).toBe(0);

    // Default policy revoke (no --ref) now succeeds cleanly on ref "policy"
    const revokeDefault = await c(["policy", "revoke", "--dir", repo, "--key-id", "bob", "--key", "founder", "--json"]);
    expect(revokeDefault.exitCode).toBe(0);
    expect((revokeDefault.json as { ref?: string }).ref).toBe("policy");

    // Default promote (no --policy-ref) now uses activePolicyDigest and succeeds cleanly on main
    const st2 = (await c(["stage", "--dir", repo, "--file", "new2.txt", "--key", "founder", "--json"])).json as { stageDigest: string };
    const promoDefault = await c(["promote", "--dir", repo, "--stage", st2.stageDigest, "--key", "founder", "--json"]);
    expect(promoDefault.exitCode).toBe(0);

    // Default policy quorum (no --ref) succeeds cleanly after main carries activePolicyDigest
    const quorumDefault = await c(["policy", "quorum", "--dir", repo, "--k", "1", "--key", "founder", "--json"]);
    expect(quorumDefault.exitCode).toBe(0);
  });
});
