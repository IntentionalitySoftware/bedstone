import { describe, expect, it } from "vitest";
import { codeOf, core, createRepo, json, kit, must, push, startHarness, sync } from "./fixtures.js";

const PROFILES = [
  "ml-dsa-65",
  "ecdsa-p384",
  "ecdsa-p256",
  "ed25519",
  "webauthn-es256",
  "ecdsa-p384+ml-dsa-65",
  "ecdsa-p256+ml-dsa-65",
  "ed25519+ml-dsa-65",
  "webauthn-es256+ml-dsa-65",
];
const name = (profile: string) => profile.replace("+", "-and-");

describe("key types", () => {
  it("detects all five at start", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const keyTypes = Object.fromEntries(core.KEY_TYPES.map((type) => [type, true]));
    const health = await json(repo, "/health", {}, null);
    expect(health).toMatchObject({ status: 200, body: { ok: true, value: { status: "ok", protocolVersion: "0.3", crypto: { keyTypes } } } });
    expect(must(await repo.actions.getResources()).crypto.keyTypes).toEqual(keyTypes);
  });

  it("accepts a stage signed with each profile, and no signature with a broken half", async (t) => {
    const keys = Object.fromEntries(PROFILES.map((profile) => [name(profile), { profile, roles: ["stage", "contributor", "promoter"] }]));
    const repo = await createRepo(await startHarness(t), { keys });
    for (const profile of PROFILES) {
      await repo.log.stage({ files: { [`${name(profile)}.txt`]: profile } }, { by: name(profile) });
      await sync(repo);
      if (!profile.includes("+")) continue;
      const broken = await repo.log.make("stage", await repo.log.stageBody(), {
        by: name(profile),
        sign: ([entry]: any[]) => [{ ...entry, companion: { ...entry.companion, sig: `AAAA${entry.companion.sig.slice(4)}` } }],
      });
      expect([profile, codeOf(await push(repo, broken))]).toEqual([profile, "SignatureInvalid"]);
    }
    expect(must(await repo.actions.getStages()).stages).toHaveLength(PROFILES.length);
  });

  it("follows allowedOrigins of the active policy for passkeys", async (t) => {
    const repo = await createRepo(await startHarness(t), { keys: { passkey: { profile: "webauthn-es256", roles: ["stage"] } } });
    const { log } = repo;
    const origin = "https://new.bedstone.example";
    const by = [{ keyId: "passkey", assertion: { origin } }];
    expect(codeOf(await push(repo, await log.make("stage", await log.stageBody(), { by })))).not.toBe("ok");
    await log.setPolicy({ allowedOrigins: [origin] });
    await sync(repo);
    expect(codeOf(await push(repo, await log.make("stage", await log.stageBody(), { by })))).toBe("ok");
  });

  it("answers UnsupportedAlgorithm, and never a signature failure, on a runtime without ML-DSA-65", async (t) => {
    const { verify, importKey } = crypto.subtle;
    const isMlDsa = (algorithm: unknown) => JSON.stringify(algorithm).includes("ML-DSA");
    const unsupported = () => Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError"));
    const pq = { roles: ["promoter", "steward"], profile: "ml-dsa-65" };
    const signed = await kit.start({ keys: { founder: pq } });
    t.onTestFinished(() => void Object.assign(crypto.subtle, { verify, importKey }));
    const harness = await startHarness(t);
    Object.assign(crypto.subtle, {
      verify: (...args: any[]) => (isMlDsa(args[0]) ? unsupported() : (verify as any).apply(crypto.subtle, args)),
      importKey: (...args: any[]) => (isMlDsa(args[2]) ? unsupported() : (importKey as any).apply(crypto.subtle, args)),
    });
    const repo = await createRepo(harness);
    expect(must(await repo.actions.getHealth()).crypto.keyTypes).toMatchObject({ "ml-dsa-65": false, "ecdsa-p384": true });
    expect(codeOf(await push({ log: signed, actions: repo.actions }, signed.entries[0]))).toBe("UnsupportedAlgorithm");
    repo.log.keys.pq = signed.keys.founder;
    const policy = { ...repo.log.policy, keys: { ...repo.log.policy.keys, pq: { id: "pq", ...signed.keys.founder.material, roles: ["stage"] } } };
    expect(codeOf(await push(repo, await repo.log.make("policy", { policy })))).toBe("UnsupportedAlgorithm");
    const allowing = { ...repo.log.policy, allowedKeyTypes: ["ed25519", "ecdsa-p384+ml-dsa-65"] };
    expect(codeOf(await push(repo, await repo.log.make("policy", { policy: allowing })))).toBe("UnsupportedAlgorithm");
    expect(must(await repo.actions.getFingerprint()).atSeq).toBe(1);
  });
});

describe("post-quantum quorums", () => {
  it("fit the default budgets: 64 hybrid signers on a revocation, and a checkpoint of 1,024 refs", async (t) => {
    const profile = "ecdsa-p384+ml-dsa-65";
    const quorum = Array.from({ length: 64 }, (_, i) => `steward-${i}`);
    const keys = Object.fromEntries(quorum.map((id) => [id, { profile, roles: ["steward"] }]));
    const refs = Array.from({ length: 1_023 }, (_, i) => `r/${String(i).padStart(4, "0")}/${"x".repeat(100)}`);
    const signers = Object.fromEntries(
      await Promise.all(
        quorum.map(async (id) => {
          const key = await kit.key(id, profile);
          return [id, async (digest: string) => core.ok(await key.signEntry(digest))];
        }),
      ),
    );
    const harness = await startHarness(t, { checkpointSigners: signers, resourceLimits: { checkpointIntervalMs: 0 } });
    const gov = await createRepo(harness, {
      keys: { ...keys, victim: { roles: ["stage"] } },
      checkpointPolicy: { keyIds: quorum, k: 64 },
      emergencyRevocation: { k: 64, roles: ["steward"] },
    });
    const revocation = await gov.log.make("revocation", { keyIds: ["victim"], reason: "r".repeat(16_384) }, { by: quorum });
    const size = kit.jcs(revocation.artifact).length;
    expect(size).toBeGreaterThan(300_000);
    expect((await json(gov, "/artifacts", { method: "POST", body: kit.jcs(revocation.artifact) })).status).toBe(200);
    gov.log.add(revocation);

    // Built with core alone: a host needs 1,023 commits to get there, and the budget is about the size.
    const log = gov.log.clone();
    for (const ref of refs) await log.commit({ ref, files: { "f.txt": "f\n" } });
    const checkpoint = await kit.checkpoint(log, { by: quorum });
    const { maxManifestBytesByKind } = must(await gov.actions.getResources()).budgets;
    expect(kit.jcs(checkpoint.artifact).length).toBeLessThan(maxManifestBytesByKind.checkpoint);
    const signed = must(await gov.actions.getCheckpoint());
    expect(signed.checkpoint.signers).toHaveLength(64);
    expect(signed.atSeq).toBe(2);
  });
});
