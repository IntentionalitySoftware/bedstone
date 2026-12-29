import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  decodeBundle,
  exportEcdsaP256PublicKeyJwk,
  p1363ToDerSignature,
  utf8Encode,
  verifyRepository,
} from "@bedstone/core";
import { runCli, type CliIo } from "../src/index.js";

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createOfflineIo(cwd: string, nowMs = 1767000000000): Partial<CliIo> {
  let tick = nowMs;
  return {
    cwd,
    env: {},
    now: () => {
      tick += 1000;
      return tick;
    },
    fetch: (async () => {
      throw new Error("UNEXPECTED NETWORK CALL IN OFFLINE MODE");
    }) as typeof globalThis.fetch,
  };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe("@bedstone/cli offline lifecycle", () => {
  it("runs full offline workflow: init -> admit -> stage -> tickets/notes/alerts -> diff -> promote -> log -> inspect -> export -> verify (zero network)", async () => {
    const root = await makeTempDir("bedstone-cli-life-");
    const repoDir = join(root, "repo");
    const seedDir = join(root, "seed");
    const stageDir = join(root, "stage-v1");
    await mkdir(repoDir, { recursive: true });
    await mkdir(seedDir, { recursive: true });
    await mkdir(stageDir, { recursive: true });

    await writeFile(join(seedDir, "spec.md"), "# SeedSpec v0\n", "utf8");
    await writeFile(join(seedDir, "policy.txt"), "initial policy\n", "utf8");

    const io = createOfflineIo(root);

    // 1. init
    const initRes = await runCli(
      [
        "init",
        "--dir",
        repoDir,
        "--rp-id",
        "bedstone.dev",
        "--key-id",
        "founder",
        "--initial-dir",
        seedDir,
        "--json",
      ],
      io,
    );
    expect(initRes.exitCode).toBe(0);
    const initJson = JSON.parse(initRes.stdout);
    expect(initJson.ok).toBe(true);
    expect(initJson.bedstoneId).toMatch(/^bedstone:[0-9a-f]{64}$/);
    expect(initJson.rpId).toBe("bedstone.dev");
    expect(initJson.keyId).toBe("founder");
    const inceptionDigest: string = initJson.inceptionDigest;

    // 2. keygen + policy admit for ephemeral agent key
    const kgRes = await runCli(
      ["keygen", "--dir", repoDir, "--key-id", "agent-1", "--json"],
      io,
    );
    expect(kgRes.exitCode).toBe(0);
    const kgJson = JSON.parse(kgRes.stdout);
    expect(kgJson.ok).toBe(true);
    expect(kgJson.keyId).toBe("agent-1");
    expect(kgJson.publicKey).toBeTruthy();

    const admitRes = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "agent-1",
        "--roles",
        "stage,contributor,observer",
        "--not-before",
        "1766999000000",
        "--not-after",
        "1767100000000",
        "--key",
        "founder",
        "--reason",
        "Admit agent-1 for SeedSpec proposals",
        "--json",
      ],
      io,
    );
    expect(admitRes.exitCode).toBe(0);
    const admitJson = JSON.parse(admitRes.stdout);
    expect(admitJson.ok).toBe(true);
    expect(admitJson.policy.activeSignerCount).toBe(2);

    const policyShowRes = await runCli(
      ["policy", "show", "--dir", repoDir, "--json"],
      io,
    );
    expect(policyShowRes.exitCode).toBe(0);
    expect(JSON.parse(policyShowRes.stdout).policy.signerCount).toBe(2);

    // 3. stage from directory
    await writeFile(join(stageDir, "spec.md"), "# SeedSpec v1\nUpdated rules.\n", "utf8");
    await writeFile(join(stageDir, "policy.txt"), "initial policy\n", "utf8");
    await writeFile(join(stageDir, "notes/changelog.md"), "- Added v1 rules\n", "utf8").catch(async () => {
      await mkdir(join(stageDir, "notes"), { recursive: true });
      await writeFile(join(stageDir, "notes/changelog.md"), "- Added v1 rules\n", "utf8");
    });

    const stageRes = await runCli(
      [
        "stage",
        "--dir",
        repoDir,
        "--from",
        stageDir,
        "--stage-id",
        "attempt-1",
        "--ttl-ms",
        "3600000",
        "--summary",
        "Propose SeedSpec v1",
        "--key",
        "agent-1",
        "--json",
      ],
      io,
    );
    expect(stageRes.exitCode).toBe(0);
    const stageJson = JSON.parse(stageRes.stdout);
    expect(stageJson.ok).toBe(true);
    expect(stageJson.stageDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(stageJson.stageId).toBe("attempt-1");
    expect(stageJson.ttlMs).toBe(3600000);
    expect(stageJson.diff.stats).toEqual({
      added: 1,
      removed: 0,
      modified: 1,
      unchanged: 1,
    });
    const stageDigest: string = stageJson.stageDigest;

    // 4. tickets add, update, list, show
    const tAddRes = await runCli(
      [
        "tickets",
        "add",
        "--dir",
        repoDir,
        "--id",
        "REV-1",
        "--title",
        "Review SeedSpec v1",
        "--status",
        "open",
        "--field",
        "priority=1",
        "--field",
        "owner=agent-1",
        "--link",
        stageDigest,
        "--comment",
        "Initial proposal staged",
        "--key",
        "agent-1",
        "--json",
      ],
      io,
    );
    expect(tAddRes.exitCode).toBe(0);
    expect(JSON.parse(tAddRes.stdout).ticket.fields).toEqual({
      priority: 1,
      owner: "agent-1",
    });

    const tUpdRes = await runCli(
      [
        "tickets",
        "update",
        "REV-1",
        "--dir",
        repoDir,
        "--status",
        "resolved",
        "--comment",
        "Reviewed and ready for promotion",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(tUpdRes.exitCode).toBe(0);
    expect(JSON.parse(tUpdRes.stdout).ticket.status).toBe("resolved");
    expect(JSON.parse(tUpdRes.stdout).ticket.deltas).toHaveLength(2);

    const tListRes = await runCli(
      ["tickets", "list", "--dir", repoDir, "--status", "resolved", "--json"],
      io,
    );
    expect(tListRes.exitCode).toBe(0);
    expect(JSON.parse(tListRes.stdout).count).toBe(1);

    const tShowRes = await runCli(
      ["tickets", "show", "REV-1", "--dir", repoDir, "--json"],
      io,
    );
    expect(tShowRes.exitCode).toBe(0);
    expect(JSON.parse(tShowRes.stdout).ticket.comments).toHaveLength(2);

    // 5. notes add, list, show
    const nAddRes = await runCli(
      [
        "notes",
        "add",
        "--dir",
        repoDir,
        "--title",
        "Verification rationale",
        "--body",
        "Confirmed JCS canonicalization invariants",
        "--tag",
        "spec,audit",
        "--target",
        stageDigest,
        "--key",
        "agent-1",
        "--json",
      ],
      io,
    );
    expect(nAddRes.exitCode).toBe(0);
    const noteDigest: string = JSON.parse(nAddRes.stdout).digest;

    const nListRes = await runCli(
      ["notes", "list", "--dir", repoDir, "--tag", "audit", "--json"],
      io,
    );
    expect(nListRes.exitCode).toBe(0);
    expect(JSON.parse(nListRes.stdout).count).toBe(1);

    const nShowRes = await runCli(
      ["notes", "show", noteDigest.slice(0, 12), "--dir", repoDir, "--json"],
      io,
    );
    expect(nShowRes.exitCode).toBe(0);
    expect(JSON.parse(nShowRes.stdout).note.title).toBe("Verification rationale");

    // 6. alerts add + resolves
    const a1Res = await runCli(
      [
        "alerts",
        "add",
        "--dir",
        repoDir,
        "--severity",
        "medium",
        "--code",
        "SPEC_DRIFT",
        "--message",
        "Check changelog entry",
        "--target",
        stageDigest,
        "--evidence-ref",
        "notes/changelog.md",
        "--key",
        "agent-1",
        "--json",
      ],
      io,
    );
    expect(a1Res.exitCode).toBe(0);
    const alert1Digest: string = JSON.parse(a1Res.stdout).digest;

    const a2Res = await runCli(
      [
        "alerts",
        "add",
        "--dir",
        repoDir,
        "--severity",
        "info",
        "--code",
        "SPEC_DRIFT_RESOLVED",
        "--message",
        "Changelog verified",
        "--resolves",
        alert1Digest,
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(a2Res.exitCode).toBe(0);
    expect(JSON.parse(a2Res.stdout).resolvedAlert.resolved).toBe(true);

    const aListRes = await runCli(
      ["alerts", "list", "--dir", repoDir, "--resolved", "--json"],
      io,
    );
    expect(aListRes.exitCode).toBe(0);
    expect(JSON.parse(aListRes.stdout).count).toBe(1);

    const aShowRes = await runCli(
      ["alerts", "show", alert1Digest, "--dir", repoDir, "--json"],
      io,
    );
    expect(aShowRes.exitCode).toBe(0);
    expect(JSON.parse(aShowRes.stdout).alert.resolved).toBe(true);

    // 7. diff main vs stage_digest (and single-arg stage diff)
    const diffRes = await runCli(
      ["diff", "main", stageDigest, "--dir", repoDir, "--json"],
      io,
    );
    expect(diffRes.exitCode).toBe(0);
    const diffJson = JSON.parse(diffRes.stdout);
    expect(diffJson.diff.stats).toEqual({
      added: 1,
      removed: 0,
      modified: 1,
      unchanged: 1,
    });
    expect(diffJson.diff.added[0].path).toBe("notes/changelog.md");
    expect(diffJson.diff.modified[0].path).toBe("spec.md");

    // 8. promote stage onto main
    const promoRes = await runCli(
      [
        "promote",
        stageDigest,
        "--dir",
        repoDir,
        "--ref",
        "main",
        "--message",
        "Promote SeedSpec v1",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(promoRes.exitCode).toBe(0);
    const promoJson = JSON.parse(promoRes.stdout);
    expect(promoJson.ok).toBe(true);
    expect(promoJson.ref).toBe("main");
    expect(promoJson.head).toBe(promoJson.promoteDigest);

    // 9. log with filters
    const logAll = await runCli(["log", "--dir", repoDir, "--json"], io);
    expect(logAll.exitCode).toBe(0);
    expect(JSON.parse(logAll.stdout).totalArtifacts).toBe(9);

    const logFiltered = await runCli(
      ["log", "--dir", repoDir, "--kind", "stage,promote", "--limit", "2", "--json"],
      io,
    );
    expect(logFiltered.exitCode).toBe(0);
    const logFilteredJson = JSON.parse(logFiltered.stdout);
    expect(logFilteredJson.count).toBe(2);
    expect(logFilteredJson.entries.map((e: { kind: string }) => e.kind)).toEqual([
      "promote",
      "stage",
    ]);

    const logRef = await runCli(
      ["log", "--dir", repoDir, "--ref", "main", "--reverse", "--json"],
      io,
    );
    expect(logRef.exitCode).toBe(0);
    expect(JSON.parse(logRef.stdout).entries[0].kind).toBe("inception");

    // 10. inspect local repo
    const inspectLocal = await runCli(["inspect", "--dir", repoDir, "--json"], io);
    expect(inspectLocal.exitCode).toBe(0);
    const inspectJson = JSON.parse(inspectLocal.stdout);
    expect(inspectJson.bedstoneId).toBe(initJson.bedstoneId);
    expect(inspectJson.counts).toMatchObject({
      artifacts: 9,
      files: 3,
      stages: 1,
      openStages: 0,
      tickets: 1,
      notes: 1,
      alerts: 2,
      openAlerts: 1,
      approvals: 0,
    });

    // 11. export bundle to file & verify NO private key material leaks
    const bundlePath = join(root, "repo.bedstone.ndjson");
    const exportRes = await runCli(
      ["export", "--dir", repoDir, "--out", bundlePath, "--json"],
      io,
    );
    expect(exportRes.exitCode).toBe(0);
    const exportJson = JSON.parse(exportRes.stdout);
    expect(exportJson.artifactCount).toBe(9);

    const rawBundle = await readFile(bundlePath, "utf8");
    expect(rawBundle).not.toContain("private_key_pkcs8");
    const founderKeyRaw = await readFile(initJson.keyPath, "utf8");
    const founderKeyObj = JSON.parse(founderKeyRaw);
    expect(rawBundle).not.toContain(founderKeyObj.private_key_pkcs8);

    // 12. verify <bundle> --json (ZERO network!)
    const verifyFileRes = await runCli(
      ["verify", bundlePath, "--json"],
      io,
    );
    expect(verifyFileRes.exitCode).toBe(0);
    const verifyJson = JSON.parse(verifyFileRes.stdout);
    expect(verifyJson.ok).toBe(true);
    expect(verifyJson.verified).toBe(true);
    expect(verifyJson.source).toBe("bundle");
    expect(verifyJson.bedstoneId).toBe(initJson.bedstoneId);
    expect(verifyJson.artifactCount).toBe(9);
    expect(verifyJson.refs.main).toBe(promoJson.promoteDigest);
    expect(verifyJson.projectionDigest).toBe(inspectJson.projectionDigest);

    // 13. export raw stdout -> verify - --json stdin pipe
    const exportPipeRes = await runCli(["export", "--dir", repoDir], io);
    expect(exportPipeRes.exitCode).toBe(0);
    expect(exportPipeRes.stdout).toBe(rawBundle);

    const verifyStdinRes = await runCli(["verify", "-", "--json"], {
      ...io,
      readStdin: async () => utf8Encode(exportPipeRes.stdout),
    });
    expect(verifyStdinRes.exitCode).toBe(0);
    expect(JSON.parse(verifyStdinRes.stdout).projectionDigest).toBe(
      verifyJson.projectionDigest,
    );

    // 14. diff directly against bundle between inception and main
    const bundleDiffRes = await runCli(
      ["diff", inceptionDigest, "main", "--bundle", bundlePath, "--json"],
      io,
    );
    expect(bundleDiffRes.exitCode).toBe(0);
    expect(JSON.parse(bundleDiffRes.stdout).diff.stats.modified).toBe(1);
    expect(JSON.parse(bundleDiffRes.stdout).diff.stats.added).toBe(1);
  });

  it("supports explicit --file / --remove staging, k-of-n multi-key promotion, and pre-signed WebAuthn assertion via --signature-file", async () => {
    const root = await makeTempDir("bedstone-cli-quorum-");
    const repoDir = join(root, "repo");
    await mkdir(repoDir, { recursive: true });
    const io = createOfflineIo(root);

    const initRes = await runCli(
      ["init", "--dir", repoDir, "--rp-id", "bedstone.dev", "--key-id", "promoter-1", "--json"],
      io,
    );
    expect(initRes.exitCode).toBe(0);

    // Admit promoter-2 (ed25519) + agent-1 (stage) + passkey-promoter (webauthn-es256)
    const p2Admit = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "promoter-2",
        "--roles",
        "promoter",
        "--generate",
        "--key",
        "promoter-1",
        "--json",
      ],
      io,
    );
    expect(p2Admit.exitCode).toBe(0);

    const a1Admit = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "agent-1",
        "--roles",
        "stage",
        "--generate",
        "--key",
        "promoter-1",
        "--json",
      ],
      io,
    );
    expect(a1Admit.exitCode).toBe(0);

    // Generate P-256 passkey and admit as webauthn-es256 promoter using JWK { kty: "EC", crv: "P-256", x, y }
    const ecPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const ecPubJwk = await exportEcdsaP256PublicKeyJwk(ecPair.publicKey);

    const pkAdmit = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "passkey-1",
        "--algorithm",
        "webauthn-es256",
        "--public-key",
        JSON.stringify(ecPubJwk),
        "--roles",
        "promoter",
        "--key",
        "promoter-1",
        "--json",
      ],
      io,
    );
    expect(pkAdmit.exitCode).toBe(0);
    expect(JSON.parse(pkAdmit.stdout).publicKey).toEqual(ecPubJwk);

    // Raise promotion quorum to k=2 with distinctFromAuthor=true
    const qRes = await runCli(
      [
        "policy",
        "quorum",
        "--dir",
        repoDir,
        "--k",
        "2",
        "--distinct-from-author",
        "true",
        "--key",
        "promoter-1",
        "--json",
      ],
      io,
    );
    expect(qRes.exitCode).toBe(0);

    // Stage an explicit file overlay
    const localSpec = join(root, "draft.md");
    await writeFile(localSpec, "# Draft via --file\n", "utf8");
    const stRes = await runCli(
      [
        "stage",
        "--dir",
        repoDir,
        "--file",
        `docs/spec.md=${localSpec}`,
        "--stage-id",
        "explicit-file-1",
        "--key",
        "agent-1",
        "--json",
      ],
      io,
    );
    expect(stRes.exitCode).toBe(0);
    const stageDigest: string = JSON.parse(stRes.stdout).stageDigest;

    // Prepare unsigned promote manifest at deterministic timestamp so WebAuthn signs exact digest
    const fixedTs = 1767000099000;
    const prepRes = await runCli(
      [
        "promote",
        stageDigest,
        "--dir",
        repoDir,
        "--signed-at",
        String(fixedTs),
        "--prepare-unsigned",
        "--json",
      ],
      io,
    );
    expect(prepRes.exitCode).toBe(0);
    const prepJson = JSON.parse(prepRes.stdout);
    expect(prepJson.webauthnChallenge).toBeTruthy();

    // Sign challenge with WebAuthn ES256 passkey and save as pre-signed --signature-file
    const rpIdHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", utf8Encode("bedstone.dev")),
    );
    const authData = new Uint8Array(37);
    authData.set(rpIdHash, 0);
    authData[32] = 0x05; // UP=1, UV=1, BE=0
    new DataView(authData.buffer).setUint32(33, 1, false);
    const clientData = utf8Encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: prepJson.webauthnChallenge,
        origin: "https://bedstone.dev",
      }),
    );
    const clientHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", clientData),
    );
    const payload = new Uint8Array(authData.length + clientHash.length);
    payload.set(authData, 0);
    payload.set(clientHash, authData.length);
    const p1363 = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        ecPair.privateKey,
        payload,
      ),
    );
    const derSig = p1363ToDerSignature(p1363);
    if (!derSig.ok) throw new Error(derSig.error.message);

    const sigPath = join(root, "passkey-sig.json");
    await writeFile(
      sigPath,
      JSON.stringify({
        algorithm: "webauthn-es256",
        signer_id: "passkey-1",
        authenticator_data: bytesToBase64Url(authData),
        client_data_json: bytesToBase64Url(clientData),
        signature: bytesToBase64Url(derSig.value),
      }),
      "utf8",
    );

    // Promote using 1 local Ed25519 key + 1 pre-signed WebAuthn assertion (2-of-3 quorum!)
    const promoRes = await runCli(
      [
        "promote",
        stageDigest,
        "--dir",
        repoDir,
        "--signed-at",
        String(fixedTs),
        "--key",
        "promoter-2",
        "--signature-file",
        sigPath,
        "--json",
      ],
      io,
    );
    expect(promoRes.exitCode).toBe(0);
    const promoJson = JSON.parse(promoRes.stdout);
    expect(promoJson.signers).toContain("promoter-2");
    expect(promoJson.signers).toContain("passkey-1");

    // Verify local repo passes offline
    const verRes = await runCli(["verify", repoDir, "--json"], io);
    expect(verRes.exitCode).toBe(0);
    expect(JSON.parse(verRes.stdout).verified).toBe(true);
  });

  it("supports optional --remote <url> --token <bearer> on read/export/stage/promote while refusing --remote on verify", async () => {
    const root = await makeTempDir("bedstone-cli-remote-");
    const repoDir = join(root, "repo");
    const stageDir = join(root, "stage");
    await mkdir(repoDir, { recursive: true });
    await mkdir(stageDir, { recursive: true });

    const offlineIo = createOfflineIo(root);
    const initRes = await runCli(
      ["init", "--dir", repoDir, "--key-id", "founder", "--json"],
      offlineIo,
    );
    expect(initRes.exitCode).toBe(0);
    const keyPath: string = JSON.parse(initRes.stdout).keyPath;

    const exportRes = await runCli(["export", "--dir", repoDir], offlineIo);
    const serverBundle = exportRes.stdout;
    const submitted: Array<{ auth: string | null; body: Record<string, unknown> }> = [];

    const mockFetch: typeof globalThis.fetch = (async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      if (url === "https://do.bedstone.dev/repo/bundle" && init?.method === "GET") {
        expect(headers.get("Authorization")).toBe("Bearer cap-tok-123");
        return new Response(serverBundle, {
          status: 200,
          headers: { "Content-Type": "application/x-ndjson" },
        });
      }
      if (url === "https://do.bedstone.dev/repo/artifacts" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        submitted.push({ auth: headers.get("Authorization"), body });
        // Verify the submitted bundle+artifact really decodes cleanly
        const decoded = await decodeBundle(serverBundle);
        if (!decoded.ok) throw new Error(decoded.error.message);
        const ver = await verifyRepository({
          artifacts: [...decoded.value.artifacts, body["manifest"] as never],
        });
        expect(ver.ok).toBe(true);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    }) as typeof globalThis.fetch;

    const remoteIo: Partial<CliIo> = {
      cwd: root,
      env: {},
      now: () => 1767000500000,
      fetch: mockFetch,
    };

    // verify MUST refuse --remote
    const verifyRemote = await runCli(
      ["verify", "--remote", "https://do.bedstone.dev/repo", "--token", "cap-tok-123", "--json"],
      remoteIo,
    );
    expect(verifyRemote.exitCode).toBe(1);
    expect(JSON.parse(verifyRemote.stdout).error.code).toBe("InvalidManifest");

    // inspect --remote works & verifies locally
    const inspectRemote = await runCli(
      ["inspect", "--remote", "https://do.bedstone.dev/repo", "--token", "cap-tok-123", "--json"],
      remoteIo,
    );
    expect(inspectRemote.exitCode).toBe(0);
    expect(JSON.parse(inspectRemote.stdout).source).toBe("remote");

    // stage --remote posts signed artifact + base64url blobs with Bearer token
    await writeFile(join(stageDir, "hello.txt"), "hello remote\n", "utf8");
    const stageRemote = await runCli(
      [
        "stage",
        "--remote",
        "https://do.bedstone.dev/repo",
        "--token",
        "cap-tok-123",
        "--from",
        stageDir,
        "--key",
        keyPath,
        "--json",
      ],
      remoteIo,
    );
    expect(stageRemote.exitCode).toBe(0);
    expect(submitted).toHaveLength(1);
    expect(submitted[0]!.auth).toBe("Bearer cap-tok-123");
    expect(Object.keys((submitted[0]!.body["blobs"] as Record<string, string>) ?? {})).toHaveLength(1);
  });
});
