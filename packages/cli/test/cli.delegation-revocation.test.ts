import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";

const dirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (dirs.length > 0) {
    const dir = dirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe("@bedstone/cli Phase 2 E2E: delegated issuers & monotonic emergency revocation", () => {
  it("runs policy admit --delegate-* -> delegate issue -> stage/notes/tickets/alerts --cert -> inspect/log --json -> policy quorum --emergency-revocation-* -> policy revoke (steward) -> offline verify", async () => {
    const repoDir = await makeTempDir("bedstone-cli-phase2-");
    const scratchDir = await makeTempDir("bedstone-cli-phase2-scratch-");
    let clock = 1_750_000_000_000;
    const io = {
      cwd: repoDir,
      env: {},
      now: () => {
        clock += 1_000;
        return clock;
      },
    };

    // Seed initial working directory files
    await mkdir(join(repoDir, "src"), { recursive: true });
    await mkdir(join(repoDir, "src2"), { recursive: true });
    await writeFile(join(repoDir, "src/hello.ts"), "export const x = 1;\n");
    await writeFile(join(repoDir, "src2/other.ts"), "export const y = 1;\n");

    // 1. init
    const initRes = await runCli(
      ["init", "--rp-id", "bedstone.test", "--allowed-origin", "https://bedstone.test", "--json"],
      io,
    );
    expect(initRes.exitCode).toBe(0);

    // 2. policy admit issuer with delegation authority
    const admitIssuer = await runCli(
      [
        "policy",
        "admit",
        "--key-id",
        "issuer-1",
        "--roles",
        "stage",
        "--generate",
        "--delegate-kinds",
        "stage,note,ticket_delta,alert",
        "--delegate-max-ttl-ms",
        "3600000",
        "--delegate-paths",
        "src",
        "--delegate-refs",
        "main",
        "--json",
      ],
      io,
    );
    expect(admitIssuer.exitCode).toBe(0);
    const admitIssuerJson = admitIssuer.json as {
      ok: boolean;
      delegation: { allowedKinds: string[]; maxTtlMs: number; allowedPathPrefixes: string[]; allowedTargetRefs: string[] };
    };
    expect(admitIssuerJson.delegation.allowedKinds).toEqual([
      "stage",
      "note",
      "ticket_delta",
      "alert",
    ]);
    expect(admitIssuerJson.delegation.maxTtlMs).toBe(3600000);
    expect(admitIssuerJson.delegation.allowedPathPrefixes).toEqual(["src"]);
    expect(admitIssuerJson.delegation.allowedTargetRefs).toEqual(["main"]);

    // 3. policy admit steward-1
    const admitSteward = await runCli(
      ["policy", "admit", "--key-id", "steward-1", "--roles", "steward", "--generate", "--json"],
      io,
    );
    expect(admitSteward.exitCode).toBe(0);

    // 4. policy quorum --emergency-revocation-k 1 --emergency-revocation-roles steward
    const setEmerg = await runCli(
      [
        "policy",
        "quorum",
        "--emergency-revocation-k",
        "1",
        "--emergency-revocation-roles",
        "steward",
        "--json",
      ],
      io,
    );
    expect(setEmerg.exitCode).toBe(0);
    const setEmergJson = setEmerg.json as {
      policy: { emergencyRevocation: { k: number; roles: string[] } | null };
    };
    expect(setEmergJson.policy.emergencyRevocation).toEqual({
      k: 1,
      roles: ["steward"],
    });

    // 5. Refuse symlink --out on delegate issue
    const symlinkTarget = join(scratchDir, "real-target.txt");
    await writeFile(symlinkTarget, "do-not-clobber");
    const symlinkOut = join(scratchDir, "cert-link.json");
    await symlink(symlinkTarget, symlinkOut);
    const symRes = await runCli(
      [
        "delegate",
        "issue",
        "--issuer",
        "issuer-1",
        "--delegate-id",
        "ephem-sym",
        "--delegate-key",
        "keygen",
        "--kinds",
        "note",
        "--ttl-ms",
        "600000",
        "--paths",
        "src",
        "--refs",
        "main",
        "--out",
        symlinkOut,
        "--json",
      ],
      io,
    );
    expect(symRes.exitCode).toBe(1);

    // 6. Issue valid delegation certificate with keygen & claims
    const certPath = join(scratchDir, "ephem-1.cert.json");
    const issueRes = await runCli(
      [
        "delegate",
        "issue",
        "--issuer",
        "issuer-1",
        "--issuer-id",
        "issuer-1",
        "--delegate-id",
        "ephem-1",
        "--delegate-key",
        "keygen",
        "--kinds",
        "stage,note,ticket_delta,alert",
        "--ttl-ms",
        "600000",
        "--paths",
        "src",
        "--refs",
        "main",
        "--claim",
        "job=build-42",
        "--claim",
        "env=ci",
        "--out",
        certPath,
        "--json",
      ],
      io,
    );
    expect(issueRes.exitCode).toBe(0);
    const issueJson = issueRes.json as {
      certDigest: string;
      delegateId: string;
      delegateKeyPath: string;
      claims: Record<string, string>;
    };
    expect(issueJson.delegateId).toBe("ephem-1");
    expect(issueJson.claims).toEqual({ job: "build-42", env: "ci" });

    // 7. Delegated stage within src/ -> succeeds
    await writeFile(join(repoDir, "src/hello.ts"), "export const x = 2;\n");
    const stageOk = await runCli(
      [
        "stage",
        "--file",
        "src/hello.ts",
        "--target-ref",
        "main",
        "--summary",
        "Delegated stage edit",
        "--cert",
        certPath,
        "--json",
      ],
      io,
    );
    expect(stageOk.exitCode).toBe(0);
    const stageOkJson = stageOk.json as {
      stageDigest: string;
      delegation: { issuerId: string; delegateId: string; certDigest: string; claims: Record<string, string> };
    };
    expect(stageOkJson.delegation).toEqual({
      issuerId: "issuer-1",
      delegateId: "ephem-1",
      certDigest: issueJson.certDigest,
      claims: { job: "build-42", env: "ci" },
    });

    // 8. Delegated stage touching sibling prefix src2/ -> rejected with InsufficientRole
    await writeFile(join(repoDir, "src2/other.ts"), "export const y = 999;\n");
    const stageSiblingFail = await runCli(
      [
        "stage",
        "--file",
        "src2/other.ts",
        "--target-ref",
        "main",
        "--cert",
        certPath,
        "--json",
      ],
      io,
    );
    expect(stageSiblingFail.exitCode).toBe(1);
    expect(
      (stageSiblingFail.json as { error: { code: string } }).error.code,
    ).toBe("InsufficientRole");

    // 9. Delegated note, ticket_delta, alert via --cert
    const noteRes = await runCli(
      ["notes", "add", "--body", "Delegated CI note", "--cert", certPath, "--json"],
      io,
    );
    expect(noteRes.exitCode).toBe(0);
    expect(
      (noteRes.json as { delegation: { issuerId: string } }).delegation.issuerId,
    ).toBe("issuer-1");

    const ticketRes = await runCli(
      [
        "tickets",
        "add",
        "T-42",
        "--title",
        "Delegated issue",
        "--comment",
        "Filed by ephem-1",
        "--cert",
        certPath,
        "--json",
      ],
      io,
    );
    expect(ticketRes.exitCode).toBe(0);
    expect(
      (ticketRes.json as { ticket: { delegation: { delegateId: string } } }).ticket.delegation
        .delegateId,
    ).toBe("ephem-1");

    const alertRes = await runCli(
      [
        "alerts",
        "add",
        "--severity",
        "medium",
        "--code",
        "CHECK_WARN",
        "--message",
        "Delegated warning",
        "--cert",
        certPath,
        "--json",
      ],
      io,
    );
    expect(alertRes.exitCode).toBe(0);
    expect(
      (alertRes.json as { alert: { delegation: { issuerId: string } } }).alert.delegation
        .issuerId,
    ).toBe("issuer-1");

    // 10. Inspect & log --json surface delegation attribution and emergencyRevocation
    const inspectRes = await runCli(["inspect", "--json"], io);
    expect(inspectRes.exitCode).toBe(0);
    const inspectJson = inspectRes.json as {
      activePolicy: { emergencyRevocation: { k: number; roles: string[] } };
      counts: { delegatedArtifacts: number };
      delegations: Array<{ issuerId: string; delegateId: string; kind: string }>;
    };
    expect(inspectJson.activePolicy.emergencyRevocation).toEqual({
      k: 1,
      roles: ["steward"],
    });
    expect(inspectJson.counts.delegatedArtifacts).toBe(4);
    expect(inspectJson.delegations).toHaveLength(4);

    const logRes = await runCli(["log", "--json"], io);
    expect(logRes.exitCode).toBe(0);
    const logJson = logRes.json as {
      entries: Array<{ kind: string; delegation?: { issuerId: string; delegateId: string } }>;
    };
    const delegatedLogEntries = logJson.entries.filter((e) => e.delegation !== undefined);
    expect(delegatedLogEntries).toHaveLength(4);

    // 11. Anti-lockout guard: steward-1 CANNOT revoke founder (promoter)
    const revFounder = await runCli(
      ["policy", "revoke", "founder", "--key", "steward-1", "--json"],
      io,
    );
    expect(revFounder.exitCode).toBe(1);
    expect((revFounder.json as { error: { code: string } }).error.code).toBe(
      "InsufficientRole",
    );

    // 12. Steward-1 CAN emergency-revoke issuer-1 on default --ref policy!
    const revIssuer = await runCli(
      ["policy", "revoke", "issuer-1", "--key", "steward-1", "--json"],
      io,
    );
    expect(revIssuer.exitCode).toBe(0);

    // 13. Post-revocation delegated note fails immediately with KeyRevoked
    const postRevNote = await runCli(
      ["notes", "add", "--body", "Post revocation", "--cert", certPath, "--json"],
      io,
    );
    expect(postRevNote.exitCode).toBe(1);
    expect((postRevNote.json as { error: { code: string } }).error.code).toBe(
      "KeyRevoked",
    );

    // 14. Export bundle and verify completely offline -> passes!
    const bundlePath = join(scratchDir, "phase2.ndjson");
    const exportRes = await runCli(["export", "--out", bundlePath, "--json"], io);
    expect(exportRes.exitCode).toBe(0);

    const verifyRes = await runCli(["verify", bundlePath, "--json"], io);
    expect(verifyRes.exitCode).toBe(0);
  });
});
