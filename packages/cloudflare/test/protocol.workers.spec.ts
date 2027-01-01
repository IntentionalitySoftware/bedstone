import { describe, expect, it } from "vitest";
import { Client, core, fingerprintOf, kit, newLog, type Answer, type Loose } from "./host.js";

/** Compares what the host says about a log with what core says about the same log in memory. */
async function expectSameState(client: Client, log: Loose): Promise<void> {
  const state = await kit.stateOf(log);
  const { value } = await client.get("/fingerprint");
  expect(value.fingerprint).toEqual(core.computeStateFingerprint(state));
  expect(value.atSeq).toBe(log.entries.at(-1).seq);
  for (const { seq } of log.entries) {
    const past = await client.get(`/fingerprint?atSeq=${seq}`);
    expect(past.value.fingerprint).toEqual(kit.must(core.stateFingerprintAt(state, seq)));
  }
  const rebuilt = await client.as({ scopes: ["admin"] }).post("/verify-and-rebuild");
  expect([rebuilt.code, rebuilt.value?.repaired]).toEqual(["ok", []]);
}

describe("accepting artifacts", () => {
  it("accepts all nine kinds and agrees with core at every position", async () => {
    const log = await newLog({
      approvalGates: [{ scope: "security", k: 1, refs: ["main"] }],
      refModes: { events: "log" },
      pinRoles: ["observer"],
      checkpointPolicy: { keyIds: ["witness"] },
    });
    const delegation = await log.delegate();
    const by = { keyId: "agent", delegation, key: await kit.key("agent") };
    const first = await log.stage({ files: { "a.txt": "one\n", "b.txt": "two\n" } }, { by });
    await log.record({ topic: "check", targets: [first], ephemeral: true }, { by: "auditor" });
    await log.reject(first, { scope: "security" });
    await log.promote(first, { approvals: [await log.approve(first, { scope: "security" })] });
    const delta = await log.stage({ delta: { set: { "c.txt": "three\n" }, remove: ["b.txt"] } });
    await log.promote(delta, { approvals: [await log.approve(delta, { scope: "security" })] });
    await log.commit({ ref: "side", files: { "side.txt": "side\n" } });
    await log.commit({ ref: "events" });
    await log.promote([await log.stage({ ref: "events" }), await log.stage({ ref: "events" })]);
    const lane = await log.record({ topic: "ticket", series: "T-1", payload: { text: "open" } }, { by: "auditor" });
    await log.record({ topic: "ticket", series: "T-1", prev: lane, payload: { text: "closed" } }, { by: "auditor" });
    const pinned = await log.stage({ files: { "pinned.txt": "kept\n" } });
    await log.record({ topic: "pin", targets: [pinned] }, { by: "auditor" });
    await log.setPolicy({ keys: { late: ["observer"] } });
    await log.revoke({ delegations: [delegation], reason: "done" });
    await log.stage({ ref: "side", files: { "open.txt": "open\n" } });
    expect(new Set(log.entries.map((entry: Loose) => entry.artifact.kind)).size).toBe(9);

    const client = new Client("all-kinds");
    await client.follow(log);
    await expectSameState(client, log);
    expect((await client.get("/state")).value.repoId).toBe(log.repoId);
  });

  const profiles = ["ml-dsa-65", "ecdsa-p384", "ecdsa-p256", "ed25519", "webauthn-es256", "ecdsa-p384+ml-dsa-65", "webauthn-es256+ml-dsa-65"];
  for (const profile of profiles) {
    it(`verifies ${profile} signatures, and refuses a broken one`, async () => {
      const key = (roles: string[]): object => ({ profile, roles });
      const log = await newLog({ keys: { founder: key(["promoter", "steward"]), builder: key(["stage"]) } });
      const client = new Client("profile");
      await client.follow(log);
      await log.promote(await log.stage({ files: { "a.txt": "a\n" } }));
      await client.follow(log, 1);
      const other = await log.make("commit", await log.commitBody({ ref: "side" }));
      const good = await log.make("commit", await log.commitBody({ ref: "side", message: "Other" }));
      await client.uploadAll(log);
      const refused = await client.submit({ artifact: { ...good.artifact, signatures: other.artifact.signatures } });
      expect([refused.status, refused.code]).toEqual([422, "SignatureInvalid"]);
      expect((await client.submit(good)).code).toBe("ok");
    });
  }

  it("keeps 400, 409, 422 and 424 apart", async () => {
    const log = await newLog();
    const client = new Client("statuses");
    await client.follow(log);
    const answer = async (kind: string, body: object, options = {}): Promise<Answer> => client.submit(await log.make(kind, body, options));

    const refused: [Answer, number, string][] = [
      [await client.post("/artifacts", "{"), 400, "InvalidManifest"],
      [await client.post("/artifacts", JSON.stringify({ kind: "note" })), 400, "InvalidManifest"],
      [await client.post("/artifacts", `${kit.jcs(log.entries[0].artifact)} `), 422, "DigestMismatch"],
      [await client.submit(log.entries[0]), 409, "DuplicateArtifact"],
      [await answer("approval", log.approvalBody("ab".repeat(32)), { by: "reviewer" }), 424, "ReferenceUnresolved"],
      [await answer("commit", await log.commitBody({ files: { "missing.txt": "never uploaded" } })), 424, "BlobUnavailable"],
      [await answer("commit", await log.commitBody(), { at: Date.now() + 900_000 }), 409, "ClockSkew"],
      [await answer("commit", await log.commitBody(), { by: "auditor" }), 422, "InsufficientRole"],
    ];
    for (const [{ status, code }, expectedStatus, expectedCode] of refused) expect([status, code]).toEqual([expectedStatus, expectedCode]);

    const stale = await log.make("record", log.recordBody(), { by: "auditor" });
    await log.commit();
    await log.setPolicy({ maxDelegationTtlMs: 1_000 });
    await client.follow(log, 1);
    const reader = await client.submit(stale);
    expect([reader.status, reader.code, reader.error.expected]).toEqual([409, "PolicyRefStale", log.policyDigest]);
    const writer = await client.as({ scopes: ["record"] }).submit(stale);
    expect([writer.code, writer.error.expected]).toEqual(["PolicyRefStale", undefined]);
    const behind = await answer("commit", await log.commitBody({ parents: [log.entries[0].digest] }));
    expect([behind.status, behind.code]).toEqual([409, "HeadMismatch"]);
    expect((await client.get("/fingerprint")).value.fingerprint.stateFingerprint).toBe(await fingerprintOf(log));
  });

  it("enforces path-scoped gates, origins, ref modes, and revocation", async () => {
    const log = await newLog({
      keys: { passkey: { profile: "webauthn-es256", roles: ["stage"] } },
      approvalGates: [{ scope: "security", k: 1, pathPrefixes: ["secure"] }],
      refModes: { events: "log" },
    });
    const client = new Client("rules");
    await log.promote(await log.stage({ files: { "README.md": "# Example\n", "open.txt": "x\n" } }));
    const gated = await log.stage({ delta: { set: { "secure/key.txt": "x\n" } } });
    await client.follow(log);
    const early = await client.submit(await log.make("promote", await log.promoteBody(gated)));
    expect(early.code).toBe("QuorumNotMet");
    expect(early.error.unmetGates).toMatchObject([{ scope: "security", pathPrefixes: ["secure"] }]);

    const mixed = await log.make("commit", { ...(await log.commitBody({ ref: "side" })), ref: "events" });
    expect((await client.submit(mixed)).code).toBe("RefModeMismatch");

    const origins = ["https://app.bedstone.example"];
    await log.setPolicy({ allowedOrigins: origins });
    await client.follow(log, log.entries.length - 1);
    const body = await log.stageBody({ files: { "p.txt": "p\n" } });
    await client.uploadAll(log);
    expect((await client.submit(await log.make("stage", body, { by: "passkey" }))).code).toBe("SignatureInvalid");
    const moved = await log.make("stage", body, { by: { keyId: "passkey", assertion: { origin: origins[0] } } });
    expect((await client.submit(moved)).code).toBe("ok");
    log.add(moved);

    await log.revoke({ keyIds: ["builder"], reason: "lost" });
    await log.approve(gated, { scope: "security" });
    await client.follow(log, log.entries.length - 2);
    const revoked = await client.submit(await log.make("stage", await log.stageBody(), { by: "builder" }));
    expect(revoked.code).toBe("KeyRevoked");
    expect((await client.submit(await log.make("promote", await log.promoteBody(gated)))).code).toBe("KeyRevoked");
  });

  it("creates a repository only under its own ID", async () => {
    const [log, other] = [await newLog(), await newLog({ metadata: { name: "other" } })];
    const client = new Client(log.repoId, { repoId: log.repoId });
    expect((await client.get("/state")).code).toBe("NotFound");
    await client.uploadAll(log);
    expect((await client.submit(other.entries[0])).code).toBe("DigestMismatch");
    expect((await client.submit(log.entries[0])).code).toBe("ok");
    expect((await client.submit(other.entries[0])).code).toBe("BindingMismatch");
    const stage = await log.make("stage", await log.stageBody(), { by: "builder" });
    expect((await client.post("/inception", kit.jcs(stage.artifact))).code).toBe("InvalidManifest");
  });
});
