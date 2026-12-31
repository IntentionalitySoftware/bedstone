import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  decodeBundle,
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  verifyCheckpoint,
  verifyRepository,
  verifyStateExtendsPin,
  type InceptionManifestUnsigned,
  type PinnedCheckpoint,
  type Policy,
  type UnsignedArtifact,
} from "@bedstone/core";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

const PERMANENT_SCAN_SQL = "FROM artifacts WHERE kind IN";

async function createFixture() {
  const founder = await generateEd25519KeyPair();
  const hostCp = await generateEd25519KeyPair();
  const hostCpKey = bytesToBase64Url(
    new Uint8Array(await crypto.subtle.exportKey("pkcs8", hostCp.privateKey)),
  );
  const t0 = Date.now() - 600_000;
  const base = await makeTreeWithBlobs({ "README.md": "warm checkpoint repo\n" });
  const policy: Policy = {
    signers: {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: founder.publicKeyBase64Url,
        roles: ["promoter", "steward", "contributor", "approver", "stage"],
      },
      "host-cp": {
        id: "host-cp",
        algorithm: "ed25519",
        public_key: hostCp.publicKeyBase64Url,
        roles: ["observer"],
      },
    },
    promotionQuorum: { k: 1, roles: ["promoter"] },
    policyQuorum: { k: 1, roles: ["promoter"] },
    checkpointPolicy: { signerIds: ["host-cp"], k: 1 },
  };
  const unsigned: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: t0,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy,
    initial_tree: base.tree,
    tree_digest: base.treeDigest,
  };
  const inception = {
    ...unsigned,
    signatures: [await mustSignEd25519(founder, "founder", unsigned)],
  };
  const digest = await digestManifest(inception as unknown as Record<string, unknown>);
  if (!digest.ok) throw new Error(digest.error.message);
  const bedstoneId = formatBedstoneId(digest.value);
  const token = await mintTestToken(
    bedstoneId,
    ["read", "stage", "append", "promote"],
    { ttlMs: 3_600_000, nowMs: t0 },
  );

  const sign = async (body: Record<string, unknown>, signedAt: number) => {
    const manifest = {
      format: FORMAT_VERSION,
      bedstone_id: bedstoneId,
      signed_at: signedAt,
      ...body,
    } as unknown as UnsignedArtifact;
    return {
      ...manifest,
      signatures: [await mustSignEd25519(founder, "founder", manifest)],
    };
  };
  const nonBranch = (kind: string, n: number, signedAt: number, extra = {}) => {
    const bodies: Record<string, Record<string, unknown>> = {
      note: { body: `note ${n}` },
      approval: { target_digest: digest.value, decision: "approved", comment: `ok ${n}` },
      alert: { severity: "info", code: "AUDIT", message: `alert ${n}`, target_digests: [digest.value] },
      ticket_delta: { ticket_id: `T-${n}`, title: `Ticket ${n}`, status: "open" },
    };
    return sign(
      {
        kind,
        policy_ref: digest.value,
        parents: [digest.value],
        ...bodies[kind],
        ...extra,
      },
      signedAt,
    );
  };
  const stageAndPromote = async (head: string, n: number, signedAt: number) => {
    const tree = await makeTreeWithBlobs({ "README.md": `revision ${n}\n` });
    const stage = await sign(
      {
        kind: "stage",
        policy_ref: digest.value,
        stage_id: `s-${n}`,
        base_commit: head,
        parents: [head],
        tree: tree.tree,
        tree_digest: tree.treeDigest,
        summary: `stage ${n}`,
      },
      signedAt,
    );
    const stageDigest = await digestManifest(stage as unknown as Record<string, unknown>);
    if (!stageDigest.ok) throw new Error(stageDigest.error.message);
    const promote = await sign(
      {
        kind: "promote",
        ref: "main",
        parents: [head],
        policy_ref: digest.value,
        stage_digest: stageDigest.value,
        tree_digest: tree.treeDigest,
        message: `promote ${n}`,
      },
      signedAt + 1,
    );
    return { stage, promote, blobs: tree.blobs };
  };

  const open = async (label: string) => {
    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName(`${label}-${crypto.randomUUID()}`),
    );
    await runInDurableObject(stub, async (inst: any) => {
      inst.setCheckpointSigner({ signerId: "host-cp", privateKey: hostCpKey });
      const res = await inst.inception({
        artifact: inception,
        blobs: base.blobs,
        token,
        nowMs: t0,
      });
      expect(res.ok).toBe(true);
    });
    return stub;
  };
  return { t0, token, bedstoneId, inceptionDigest: digest.value, nonBranch, stageAndPromote, open };
}

type Fixture = Awaited<ReturnType<typeof createFixture>>;

function permanentRowsSync(inst: any): Array<{ kind: string; digest: string }> {
  return inst.ctx.storage.sql
    .exec(
      "SELECT kind, digest FROM artifacts WHERE kind IN ('ticket_delta', 'note', 'alert', 'approval') ORDER BY seq ASC",
    )
    .toArray();
}

async function verifyOffline(inst: any, fixture: Fixture, pin?: PinnedCheckpoint) {
  const bundle = await inst.exportBundle({ token: fixture.token });
  expect(bundle.ok).toBe(true);
  const decoded = await decodeBundle(bundle.value.ndjson);
  if (!decoded.ok) throw new Error(decoded.error.message);
  const repo = await verifyRepository(
    {
      expectedBedstoneId: fixture.bedstoneId,
      artifacts: decoded.value.records.map((r) => ({
        rawJson: r.rawJson,
        expectedDigest: r.digest,
      })),
    },
    { verifyBlobs: true, ports: { blobs: decoded.value.blobStore } },
  );
  if (!repo.ok) throw new Error(repo.error.message);
  const checkpoint = await verifyCheckpoint({
    state: repo.value,
    checkpoint: decoded.value.checkpoint!,
    ...(pin ? { pinnedCheckpoint: pin } : {}),
  });
  if (!checkpoint.ok) throw new Error(checkpoint.error.message);
  if (pin) {
    expect((await verifyStateExtendsPin(repo.value, pin)).ok).toBe(true);
  }
  return { ndjson: bundle.value.ndjson as string, checkpoint: checkpoint.value };
}

function traceSql(inst: any, onExec?: (query: string) => void) {
  const raw: SqlStorage = inst.ctx.storage.sql;
  const calls: Array<{ query: string; cursor: SqlStorageCursor<any> }> = [];
  inst.sql = new Proxy(raw, {
    get(target, prop) {
      if (prop === "exec") {
        return (query: string, ...bindings: unknown[]) => {
          onExec?.(query);
          const cursor = target.exec(query, ...bindings);
          calls.push({ query, cursor });
          return cursor;
        };
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return {
    calls,
    rowsRead: () => calls.reduce((sum, c) => sum + c.cursor.rowsRead, 0),
    permanentScans: () => calls.filter((c) => c.query.includes(PERMANENT_SCAN_SQL)).length,
    restore: () => {
      inst.sql = raw;
    },
  };
}

describe("Warm permanent non-branch checkpoint cache", () => {
  it("emits byte-identical checkpoints and bundles from warm and cold-rebuilt DOs across every permanent kind", async () => {
    const fixture = await createFixture();
    const warm = await fixture.open("cp-warm");
    const cold = await fixture.open("cp-cold");

    const writes: Array<{ artifact: any; blobs?: any; at: number }> = [];
    let head = fixture.inceptionDigest;
    let at = fixture.t0;
    for (let round = 0; round < 3; round++) {
      for (const kind of ["note", "approval", "alert", "ticket_delta"]) {
        at += 10;
        writes.push({ artifact: await fixture.nonBranch(kind, round, at), at });
      }
      at += 10;
      const cycle = await fixture.stageAndPromote(head, round, at);
      writes.push({ artifact: cycle.stage, blobs: cycle.blobs, at });
      writes.push({ artifact: cycle.promote, at: at + 1 });
      const promoted = await digestManifest(cycle.promote as unknown as Record<string, unknown>);
      if (!promoted.ok) throw new Error(promoted.error.message);
      head = promoted.value;
    }

    const run = (stub: typeof warm, rebuild: boolean) =>
      runInDurableObject(stub, async (inst: any) => {
        const checkpoints: string[] = [];
        let pin: PinnedCheckpoint | undefined;
        for (const write of writes) {
          if (rebuild) {
            expect((await inst.verifyAndRebuild({ token: fixture.token })).ok).toBe(true);
            expect(inst.permanentNonBranchCache).toBeNull();
          }
          const res = await inst.submitArtifact({
            artifact: write.artifact,
            blobs: write.blobs,
            token: fixture.token,
            nowMs: write.at,
          });
          expect(res.ok).toBe(true);
          checkpoints.push(
            inst.ctx.storage.sql
              .exec("SELECT latest_checkpoint_json AS json FROM policy_state")
              .one().json,
          );
          if (write.artifact.kind === "promote") {
            pin = (await verifyOffline(inst, fixture, pin)).checkpoint.nextPin;
          }
        }
        if (!rebuild) {
          expect(inst.permanentNonBranchCache).toEqual(permanentRowsSync(inst));
          expect(inst.permanentNonBranchCache).toHaveLength(12);
        }
        return { checkpoints, ndjson: (await verifyOffline(inst, fixture, pin)).ndjson };
      });

    const warmRun = await run(warm, false);
    const coldRun = await run(cold, true);
    expect(warmRun.checkpoints).toEqual(coldRun.checkpoints);
    expect(warmRun.ndjson).toBe(coldRun.ndjson);
  });

  it("reads zero historical artifact rows on a warm checkpointed promote at N = 0, 1,000, and 5,000", async () => {
    const warmRowsRead: number[] = [];
    for (const prior of [0, 1_000, 5_000]) {
      const fixture = await createFixture();
      const stub = await fixture.open(`cp-rows-${prior}`);
      await runInDurableObject(stub, async (inst: any) => {
        inst.ctx.storage.sql.exec(
          `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
           INSERT INTO artifacts (digest, kind, parent_digests, raw_json, created_at)
           SELECT printf('%064x', i), 'note', '[]', '{}', 0 FROM n WHERE i <= ?`,
          prior,
          prior,
        );
        inst.permanentNonBranchCache = null;

        let head = fixture.inceptionDigest;
        for (let n = 0; n < 3; n++) {
          const at = fixture.t0 + 10 + n * 10;
          const cycle = await fixture.stageAndPromote(head, n, at);
          const staged = await inst.submitArtifact({
            artifact: cycle.stage,
            blobs: cycle.blobs,
            token: fixture.token,
            nowMs: at,
          });
          expect(staged.ok).toBe(true);
          const trace = traceSql(inst);
          const promoted = await inst.submitArtifact({
            artifact: cycle.promote,
            token: fixture.token,
            nowMs: at + 1,
          });
          trace.restore();
          expect(promoted.ok).toBe(true);
          head = promoted.value.digest;
          if (n === 0) {
            expect(trace.permanentScans()).toBe(1);
            expect(trace.rowsRead()).toBeGreaterThanOrEqual(prior);
          } else {
            expect(trace.permanentScans()).toBe(0);
          }
          if (n === 2) warmRowsRead.push(trace.rowsRead());
        }
        const checkpoint = await inst.getCheckpoint({ token: fixture.token });
        expect(checkpoint.value.checkpoint.permanent_non_branch_count).toBe(prior);
      });
    }
    expect(warmRowsRead[1]).toBe(warmRowsRead[0]);
    expect(warmRowsRead[2]).toBe(warmRowsRead[0]);
    expect(warmRowsRead[0]).toBeLessThan(200);
  });

  it("never leaves the warm cache out of sync after rejection, rollback, SQLITE_FULL, concurrency, or verifyAndRebuild()", async () => {
    const fixture = await createFixture();
    const stub = await fixture.open("cp-rollback");
    await runInDurableObject(stub, async (inst: any) => {
      let at = fixture.t0;
      const submit = async (artifact: unknown, nowMs: number) =>
        inst.submitArtifact({ artifact, token: fixture.token, nowMs });
      const expectInSync = async (count: number) => {
        const rows = permanentRowsSync(inst);
        expect(rows).toHaveLength(count);
        if (inst.permanentNonBranchCache !== null) {
          expect(inst.permanentNonBranchCache).toEqual(rows);
        }
        const verified = await verifyOffline(inst, fixture);
        expect(verified.checkpoint.checkpoint.permanent_non_branch_count).toBe(count);
      };

      const first = await fixture.nonBranch("note", 1, (at += 10));
      expect((await submit(first, at)).ok).toBe(true);
      await expectInSync(1);

      expect((await submit(first, at)).ok).toBe(false);
      expect(inst.permanentNonBranchCache).toHaveLength(1);
      await expectInSync(1);

      for (const message of ["injected failure", "database or disk is full: SQLITE_FULL"]) {
        const doomed = await fixture.nonBranch("alert", at, (at += 10));
        const trace = traceSql(inst, (query) => {
          if (query.startsWith("INSERT INTO event_outbox")) throw new Error(message);
        });
        const outcome = await submit(doomed, at).catch((e: Error) => e);
        trace.restore();
        if (outcome instanceof Error) {
          expect(outcome.message).toContain(message);
        } else {
          expect(outcome.ok).toBe(false);
          expect(outcome.error.code).toBe("CapacityExceeded");
        }
        expect(inst.permanentNonBranchCache).toBeNull();
        await expectInSync(1);
        inst.cachedCapacityBand = "normal";
      }

      const afterRollback = await fixture.nonBranch("ticket_delta", 2, (at += 10));
      expect((await submit(afterRollback, at)).ok).toBe(true);
      await expectInSync(2);

      const concurrentAt = (at += 10);
      const concurrent = await Promise.all(
        ["note", "alert", "approval"].map((kind) => fixture.nonBranch(kind, 3, concurrentAt)),
      );
      const settled = await Promise.all(concurrent.map((a) => submit(a, concurrentAt)));
      expect(settled.map((r) => r.ok)).toEqual([true, true, true]);
      await expectInSync(5);

      inst.permanentNonBranchCache.push({ kind: "note", digest: "f".repeat(64) });
      expect((await inst.verifyAndRebuild({ token: "invalid" })).ok).toBe(false);
      expect(inst.permanentNonBranchCache).toHaveLength(6);
      expect((await inst.verifyAndRebuild({ token: fixture.token })).ok).toBe(true);
      expect(inst.permanentNonBranchCache).toBeNull();
      const afterRebuild = await fixture.nonBranch("note", 4, (at += 10));
      expect((await submit(afterRebuild, at)).ok).toBe(true);
      await expectInSync(6);
    });
  });
});
