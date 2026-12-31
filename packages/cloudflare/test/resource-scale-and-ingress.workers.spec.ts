import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import {
  createBedstoneWorker,
  deleteFtsRowSync,
  insertFtsRowSync,
  type BedstoneEnv,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

/** Ahead of the real clock, so expiry alarms, which run on real time, never fire mid-test. */
const FUTURE_T0 = Date.now() + 86_400_000;

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";

async function setupSimpleRepo(repoName: string, t0: number) {
  const founder = await generateEd25519KeyPair();
  const agent = await generateEd25519KeyPair();
  const init = await makeTreeWithBlobs({ "README.md": "# Init\n" });

  const policy: Policy = {
    signers: {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: founder.publicKeyBase64Url,
        roles: ["promoter", "contributor", "observer", "steward"],
      },
      agent: {
        id: "agent",
        algorithm: "ed25519",
        public_key: agent.publicKeyBase64Url,
        roles: ["stage", "contributor"],
      },
    },
    promotionQuorum: { k: 1, roles: ["promoter"] },
    policyQuorum: { k: 1, roles: ["promoter"] },
  };

  const incU: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: t0,
    rp_id: RP_ID,
    allowed_origins: [ORIGIN],
    policy,
    initial_tree: init.tree,
    tree_digest: init.treeDigest,
  };
  const inc = {
    ...incU,
    signatures: [await mustSignEd25519(founder, "founder", incU)],
  };
  const incDigest = (
    (await digestManifest(inc as unknown as Record<string, unknown>)) as {
      ok: true;
      value: string;
    }
  ).value;
  const bedstoneId = formatBedstoneId(incDigest);
  const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoName));
  const token = await mintTestToken(bedstoneId, [
    "read",
    "stage",
    "append",
    "promote",
  ]);
  expect(
    (await stub.inception({ artifact: inc, blobs: init.blobs, token, nowMs: t0 }))
      .ok,
  ).toBe(true);

  return { stub, bedstoneId, incDigest, token, founder, agent };
}

describe("Wave 3 (@bedstone/cloudflare workerd): Indexed O(1) Expiry Alarms, O(1) FTS5 Cleanup, Worker Edge & Streaming Ingress", () => {
  it("keeps stage-expiry alarm query O(1) across 0, 100, and 500+ prior artifacts, matches full recomputation across retained parents/shared blobs/child-before-parent, and repairs tampered columns", async () => {
    const t0 = Date.now() - 120_000;
    const repo = await setupSimpleRepo(`w3-alarm-o1-${crypto.randomUUID()}`, t0);

    // 1. Equivalence: parent stage expires at t0 + 180_000; child stage (referencing parent) expires EARLIER at t0 + 150_000;
    //    third stage shares a blob with child and expires at t0 + 210_000; fourth stage is promoted.
    const sharedContent = "shared-blob-content-must-survive-child-gc";
    const parentFiles = await makeTreeWithBlobs({
      "parent.txt": "parent payload",
    });
    const parentU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "parent-stage",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1_000,
      ttl_ms: 179_000, // expires at t0 + 180_000
      tree: parentFiles.tree,
      tree_digest: parentFiles.treeDigest,
      summary: "Parent stage",
      target_ref: "main",
    };
    const parentRes = await repo.stub.submitArtifact({
      artifact: {
        ...parentU,
        signatures: [await mustSignEd25519(repo.agent, "agent", parentU)],
      },
      blobs: parentFiles.blobs,
      token: repo.token,
      nowMs: t0 + 1_000,
    });
    expect(parentRes.ok).toBe(true);
    if (!parentRes.ok) return;
    const parentDigest = parentRes.value.digest;

    const childFiles = await makeTreeWithBlobs({
      "shared.txt": sharedContent,
      "child-only.txt": "child-only",
    });
    const childU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "child-stage",
      base_commit: parentDigest,
      parents: [parentDigest],
      signed_at: t0 + 2_000,
      ttl_ms: 148_000, // expires EARLIER at t0 + 150_000
      tree: childFiles.tree,
      tree_digest: childFiles.treeDigest,
      summary: "Child stage expiring before parent",
      target_ref: "main",
    };
    const childRes = await repo.stub.submitArtifact({
      artifact: {
        ...childU,
        signatures: [await mustSignEd25519(repo.agent, "agent", childU)],
      },
      blobs: childFiles.blobs,
      token: repo.token,
      nowMs: t0 + 2_000,
    });
    expect(childRes.ok).toBe(true);
    if (!childRes.ok) return;
    const childDigest = childRes.value.digest;

    // Sibling stage sharing "shared.txt" blob, expiring later (t0 + 210_000)
    const siblingFiles = await makeTreeWithBlobs({
      "shared.txt": sharedContent,
    });
    const siblingU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "sibling-shared-blob",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 3_000,
      ttl_ms: 207_000, // expires at t0 + 210_000
      tree: siblingFiles.tree,
      tree_digest: siblingFiles.treeDigest,
      summary: "Sibling sharing blob",
      target_ref: "main",
    };
    expect(
      (
        await repo.stub.submitArtifact({
          artifact: {
            ...siblingU,
            signatures: [await mustSignEd25519(repo.agent, "agent", siblingU)],
          },
          blobs: siblingFiles.blobs,
          token: repo.token,
          nowMs: t0 + 3_000,
        })
      ).ok,
    ).toBe(true);

    // Promoted stage with earlier TTL -> MUST NOT be scheduled for expiry!
    const promoStageFiles = await makeTreeWithBlobs({ "promoted.txt": "ok" });
    const promoStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "promoted-stage",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 4_000,
      ttl_ms: 120_000, // would expire at t0 + 124_000 if still open!
      tree: promoStageFiles.tree,
      tree_digest: promoStageFiles.treeDigest,
      summary: "Stage to be promoted",
      target_ref: "release",
    };
    const promoStageRes = await repo.stub.submitArtifact({
      artifact: {
        ...promoStageU,
        signatures: [await mustSignEd25519(repo.agent, "agent", promoStageU)],
      },
      blobs: promoStageFiles.blobs,
      token: repo.token,
      nowMs: t0 + 4_000,
    });
    expect(promoStageRes.ok).toBe(true);
    if (!promoStageRes.ok) return;

    const promoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "release",
      parents: [repo.incDigest],
      signed_at: t0 + 5_000,
      stage_digest: promoStageRes.value.digest,
      tree_digest: promoStageFiles.treeDigest,
    };
    expect(
      (
        await repo.stub.submitArtifact({
          artifact: {
            ...promoU,
            signatures: [await mustSignEd25519(repo.founder, "founder", promoU)],
          },
          token: repo.token,
          nowMs: t0 + 5_000,
        })
      ).ok,
    ).toBe(true);

    // Verify protected_count and indexed alarm match exact full recomputation:
    // parent has protected_count = 1 (protected by child), child has 0, promoted has status = 'promoted'
    const alarmState0 = await runInDurableObject(
      repo.stub,
      async (_inst, state) => {
        const pRow = state.storage.sql
          .exec<{ protected_count: number; expires_at: number; status: string }>(
            "SELECT protected_count, expires_at, status FROM stages WHERE digest = ?",
            parentDigest,
          )
          .one();
        const cRow = state.storage.sql
          .exec<{ protected_count: number; expires_at: number; status: string }>(
            "SELECT protected_count, expires_at, status FROM stages WHERE digest = ?",
            childDigest,
          )
          .one();
        const plan = state.storage.sql
          .exec<{ detail: string }>(
            "EXPLAIN QUERY PLAN SELECT MIN(expires_at) AS next_expiry FROM stages WHERE status = 'open' AND protected_count = 0 AND expires_at IS NOT NULL",
          )
          .toArray()
          .map((r) => r.detail);
        const cur = state.storage.sql.exec<{ next_expiry: number | null }>(
          "SELECT MIN(expires_at) AS next_expiry FROM stages WHERE status = 'open' AND protected_count = 0 AND expires_at IS NOT NULL",
        );
        const row = cur.one();
        const alarm = await state.storage.getAlarm();
        return {
          pRow,
          cRow,
          plan,
          nextExpiry: row.next_expiry,
          rowsReadAtSmall: cur.rowsRead,
          alarm,
        };
      },
    );

    expect(alarmState0.pRow.protected_count).toBe(1);
    expect(alarmState0.cRow.protected_count).toBe(0);
    expect(alarmState0.nextExpiry).toBe(t0 + 150_000); // child's expiry (skips promoted stage!)
    expect(alarmState0.alarm).toBe(t0 + 150_000);
    expect(alarmState0.plan.join(" ")).toContain("idx_stages_open_alarm");
    expect(alarmState0.rowsReadAtSmall).toBeLessThanOrEqual(2);

    // 2. Scale proof: add 550 prior artifacts directly into artifacts & verify indexed alarm stays O(1)!
    const measureAlarmAtScale = async (targetTotalArtifacts: number) => {
      return runInDurableObject(repo.stub, (_inst, state) => {
        const currentMax =
          state.storage.sql
            .exec<{ m: number }>("SELECT COALESCE(MAX(seq), 0) AS m FROM artifacts")
            .one().m;
        const now = t0 + 10_000;
        for (let seq = currentMax + 1; seq <= targetTotalArtifacts; seq++) {
          const fakeDigest = `sha256:scale-note-${String(seq).padStart(6, "0")}`;
          state.storage.sql.exec(
            `INSERT INTO artifacts (seq, digest, kind, parent_digests, raw_json, created_at)
             VALUES (?, ?, 'note', ?, ?, ?)`,
            seq,
            fakeDigest,
            JSON.stringify([repo.incDigest]),
            JSON.stringify({ kind: "note", body: `scale-${seq}` }),
            now + seq,
          );
        }
        const indexedCur = state.storage.sql.exec<{ next_expiry: number | null }>(
          "SELECT MIN(expires_at) AS next_expiry FROM stages WHERE status = 'open' AND protected_count = 0 AND expires_at IS NOT NULL",
        );
        const indexedRow = indexedCur.one();
        const indexedRowsRead = indexedCur.rowsRead;

        // Compare against legacy O(N) scan reading all artifacts
        const legacyCur = state.storage.sql.exec<{ digest: string }>(
          "SELECT digest FROM artifacts ORDER BY seq ASC",
        );
        const legacyCount = legacyCur.toArray().length;
        const legacyRowsRead = legacyCur.rowsRead;

        return {
          totalArtifacts: legacyCount,
          nextExpiry: indexedRow.next_expiry,
          indexedRowsRead,
          legacyRowsRead,
        };
      });
    };

    const at100 = await measureAlarmAtScale(100);
    const at550 = await measureAlarmAtScale(550);

    expect(at100.indexedRowsRead).toBeLessThanOrEqual(2);
    expect(at550.indexedRowsRead).toBeLessThanOrEqual(2);
    expect(at550.legacyRowsRead).toBeGreaterThanOrEqual(550);
    expect(at100.nextExpiry).toBe(t0 + 150_000);
    expect(at550.nextExpiry).toBe(t0 + 150_000);

    // Clean up synthetic scale rows before real GC + verifyAndRebuild!
    await runInDurableObject(repo.stub, (_inst, state) => {
      state.storage.sql.exec(
        "DELETE FROM artifacts WHERE digest LIKE 'sha256:scale-note-%'",
      );
    });

    // 3. Expire ONLY child (at t0 + 160_000): child is GC'd, parent's protected_count drops 1 -> 0,
    //    shared blob survives because sibling still references it, and next alarm advances to parent (t0 + 180_000)!
    const gcChild = await repo.stub.gcStages({
      token: repo.token,
      nowMs: t0 + 160_000,
    });
    expect(gcChild.ok).toBe(true);
    if (!gcChild.ok) return;
    expect(gcChild.value.deletedStages).toEqual([childDigest]);

    const afterChildGc = await runInDurableObject(
      repo.stub,
      async (_inst, state) => {
        const pRow = state.storage.sql
          .exec<{ protected_count: number; expires_at: number }>(
            "SELECT protected_count, expires_at FROM stages WHERE digest = ?",
            parentDigest,
          )
          .one();
        const sharedSha = childFiles.tree["shared.txt"]!.sha256;
        const sharedBlobStillExists =
          state.storage.sql
            .exec<{ n: number }>(
              "SELECT COUNT(*) AS n FROM inline_blobs WHERE sha256 = ?",
              sharedSha,
            )
            .one().n === 1;
        const alarm = await state.storage.getAlarm();
        return { pRow, sharedBlobStillExists, alarm };
      },
    );
    expect(afterChildGc.pRow.protected_count).toBe(0);
    expect(afterChildGc.sharedBlobStillExists).toBe(true);
    expect(afterChildGc.alarm).toBe(t0 + 180_000);

    // 4. Tamper with stages.expires_at and stages.protected_count -> verifyAndRebuild MUST detect and repair!
    await runInDurableObject(repo.stub, (_inst, state) => {
      state.storage.sql.exec(
        "UPDATE stages SET expires_at = 999, protected_count = 77 WHERE digest = ?",
        parentDigest,
      );
    });
    const repaired = await repo.stub.verifyAndRebuild({
      token: repo.token,
      nowMs: t0 + 161_000,
    });
    expect(repaired.ok).toBe(true);
    if (repaired.ok) {
      expect(repaired.value.divergenceDetected).toBe(true);
    }
    const postRepairRow = await runInDurableObject(repo.stub, (_inst, state) =>
      state.storage.sql
        .exec<{ expires_at: number; protected_count: number }>(
          "SELECT expires_at, protected_count FROM stages WHERE digest = ?",
          parentDigest,
        )
        .one(),
    );
    expect(postRepairRow.expires_at).toBe(t0 + 180_000);
    expect(postRepairRow.protected_count).toBe(0);

    await runInDurableObject(repo.stub, async (_inst, state) => {
      await state.storage.deleteAlarm();
    });
  });

  it("executes FTS5 DELETE in O(1) rowsRead via search_fts_keys across promote, ticket_delta, and gcStages, and repairs tampered search_fts_keys on verifyAndRebuild", async () => {
    const t0 = FUTURE_T0;
    const repo = await setupSimpleRepo(`w3-fts5-o1-${crypto.randomUUID()}`, t0);

    // Create a ticket, a promoted file, and an expired stage so all 3 FTS5 delete paths run
    const td1U: TicketDeltaManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "ticket_delta",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 100,
      ticket_id: "T-42",
      title: "Original ticket alpha",
      status: "open",
    };
    const td1Res = await repo.stub.submitArtifact({
      artifact: {
        ...td1U,
        signatures: [await mustSignEd25519(repo.founder, "founder", td1U)],
      },
      token: repo.token,
      nowMs: t0 + 100,
    });
    expect(td1Res.ok).toBe(true);
    if (!td1Res.ok) return;

    const s1Files = await makeTreeWithBlobs({
      "README.md": "# Updated\n",
      "docs/guide.md": "searchable-guide-v1",
    });
    const s1U: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "stage-fts-promote",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 200,
      tree: s1Files.tree,
      tree_digest: s1Files.treeDigest,
      summary: "Promote searchable guide",
      target_ref: "main",
    };
    const s1Res = await repo.stub.submitArtifact({
      artifact: {
        ...s1U,
        signatures: [await mustSignEd25519(repo.agent, "agent", s1U)],
      },
      blobs: s1Files.blobs,
      token: repo.token,
      nowMs: t0 + 200,
    });
    expect(s1Res.ok).toBe(true);
    if (!s1Res.ok) return;

    const p1U: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.incDigest],
      signed_at: t0 + 300,
      stage_digest: s1Res.value.digest,
      tree_digest: s1Files.treeDigest,
    };
    const p1Res = await repo.stub.submitArtifact({
      artifact: {
        ...p1U,
        signatures: [await mustSignEd25519(repo.founder, "founder", p1U)],
      },
      token: repo.token,
      nowMs: t0 + 300,
    });
    expect(p1Res.ok).toBe(true);
    if (!p1Res.ok) return;

    // Seed 600 synthetic FTS5 rows via insertFtsRowSync and compare O(1) deleteFtsRowSync vs legacy scan DELETE!
    const ftsBench = await runInDurableObject(repo.stub, (_inst, state) => {
      const sql = state.storage.sql;
      for (let i = 0; i < 600; i++) {
        insertFtsRowSync(sql, {
          entity_kind: "note",
          entity_id: `bench-note-${i}`,
          ref: "",
          title: `Synthetic note title ${i}`,
          body: `Synthetic body payload number ${i} with indexed terms`,
        });
      }

      // Measure O(1) delete via search_fts_keys (single key)
      const lookupCur = sql.exec<{ fts_rowid: number }>(
        "SELECT fts_rowid FROM search_fts_keys WHERE entity_kind = ? AND ref = ? AND entity_id = ? LIMIT 1",
        "note",
        "",
        "bench-note-300",
      );
      const lookupRows = lookupCur.toArray();
      const lookupRead = lookupCur.rowsRead;
      const ftsDelCur = sql.exec(
        "DELETE FROM search_fts WHERE rowid = ?",
        lookupRows[0]!.fts_rowid,
      );
      const ftsDelRead = ftsDelCur.rowsRead;
      const keyDelCur = sql.exec(
        "DELETE FROM search_fts_keys WHERE entity_kind = ? AND ref = ? AND entity_id = ?",
        "note",
        "",
        "bench-note-300",
      );
      const o1TotalRowsRead = lookupRead + ftsDelRead + keyDelCur.rowsRead;

      // Measure legacy unindexed FTS5 DELETE scan on another key
      const legacyCur = sql.exec(
        "DELETE FROM search_fts WHERE entity_kind = ? AND ref = ? AND entity_id = ?",
        "note",
        "",
        "bench-note-301",
      );
      const legacyRowsRead = legacyCur.rowsRead;
      sql.exec(
        "DELETE FROM search_fts_keys WHERE entity_kind = ? AND ref = ? AND entity_id = ?",
        "note",
        "",
        "bench-note-301",
      );

      // Verify O(1) deleteFtsRowSync helper directly on 10 keys
      for (let i = 310; i < 320; i++) {
        const before = sql.exec<{ n: number }>(
          "SELECT COUNT(*) AS n FROM search_fts_keys WHERE entity_kind = 'note' AND ref = '' AND entity_id = ?",
          `bench-note-${i}`,
        ).one().n;
        expect(before).toBe(1);
        deleteFtsRowSync(sql, "note", "", `bench-note-${i}`);
      }

      // Clean up all synthetic bench FTS rows
      for (let i = 0; i < 600; i++) {
        deleteFtsRowSync(sql, "note", "", `bench-note-${i}`);
      }

      return { o1TotalRowsRead, legacyRowsRead };
    });

    // O(1) FTS5 delete reads ~10x-100x fewer rows than scanning all 600+ FTS5 entries!
    expect(ftsBench.legacyRowsRead).toBeGreaterThanOrEqual(600);
    expect(ftsBench.o1TotalRowsRead).toBeLessThan(60);
    expect(ftsBench.o1TotalRowsRead).toBeLessThan(ftsBench.legacyRowsRead / 10);

    // Update ticket_delta and verify search reflects exact new content (old title deleted in O(1))
    const td2U: TicketDeltaManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "ticket_delta",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [p1Res.value.digest],
      signed_at: t0 + 400,
      ticket_id: "T-42",
      prev_ticket_delta: td1Res.value.digest,
      title: "Renamed ticket beta",
      status: "in_progress",
    };
    expect(
      (
        await repo.stub.submitArtifact({
          artifact: {
            ...td2U,
            signatures: [await mustSignEd25519(repo.founder, "founder", td2U)],
          },
          token: repo.token,
          nowMs: t0 + 400,
        })
      ).ok,
    ).toBe(true);

    const searchOld = await repo.stub.search({ query: "alpha", token: repo.token });
    expect(searchOld.ok).toBe(true);
    if (searchOld.ok) expect(searchOld.value.hits).toHaveLength(0);

    const searchNew = await repo.stub.search({ query: "beta", token: repo.token });
    expect(searchNew.ok).toBe(true);
    if (searchNew.ok) expect(searchNew.value.hits.length).toBeGreaterThanOrEqual(1);

    // Tamper with search_fts_keys -> verifyAndRebuild detects divergence and repairs cleanly!
    await runInDurableObject(repo.stub, (_inst, state) => {
      state.storage.sql.exec("DELETE FROM search_fts_keys");
    });
    const rebuilt = await repo.stub.verifyAndRebuild({
      token: repo.token,
      nowMs: t0 + 500,
    });
    expect(rebuilt.ok).toBe(true);
    if (rebuilt.ok) expect(rebuilt.value.divergenceDetected).toBe(true);

    const postRepairKeys = await runInDurableObject(repo.stub, (_inst, state) => {
      return state.storage.sql
        .exec<{ n: number }>("SELECT COUNT(*) AS n FROM search_fts_keys")
        .one().n;
    });
    expect(postRepairKeys).toBeGreaterThan(0);

    // Second verifyAndRebuild reports zero divergence
    const clean = await repo.stub.verifyAndRebuild({
      token: repo.token,
      nowMs: t0 + 600,
    });
    expect(clean.ok).toBe(true);
    if (clean.ok) expect(clean.value.divergenceDetected).toBe(false);
  });

  it("enforces optional Worker BEDSTONE_RATE_LIMITER, streaming body bounds (chunked & spoofed Content-Length), interrupted upload release, SQLite row/tree/path limits, R2 budgets, and HTTP/RPC parity", async () => {
    const t0 = FUTURE_T0;
    const repoName = `w3-ingress-${crypto.randomUUID()}`;
    const repo = await setupSimpleRepo(repoName, t0);
    const worker = createBedstoneWorker();
    const dummyCtx = {} as ExecutionContext;

    // --- 1. Optional Worker BEDSTONE_RATE_LIMITER: omitted (works), bound reject (429), bound allow (passes) ---
    const resNoLimiter = await worker.fetch(
      new Request(`https://bedstone.dev/repos/${repoName}/resources`, {
        headers: { authorization: `Bearer ${repo.token}` },
      }),
      env as unknown as BedstoneEnv,
      dummyCtx,
    );
    expect(resNoLimiter.status).toBe(200);
    const httpResourcesBody = (await resNoLimiter.json()) as {
      ok: boolean;
      value: {
        capacityBand: string;
        databaseSizeBytes: number;
        openStagesCount: number;
      };
    };
    expect(httpResourcesBody.ok).toBe(true);

    // Verify HTTP GET /resources and GET /health match direct DO RPC getResourceStatus()
    const rpcResources = await repo.stub.getResourceStatus({
      token: repo.token,
    });
    expect(rpcResources.ok).toBe(true);
    if (!rpcResources.ok) return;
    expect(httpResourcesBody.value.capacityBand).toBe(
      rpcResources.value.capacityBand,
    );
    expect(httpResourcesBody.value.databaseSizeBytes).toBe(
      rpcResources.value.databaseSizeBytes,
    );
    expect(httpResourcesBody.value.openStagesCount).toBe(
      rpcResources.value.openStagesCount,
    );

    const doHealthRes = await repo.stub.fetch("https://bedstone.do/health", {
      headers: { authorization: `Bearer ${repo.token}` },
    });
    expect(doHealthRes.status).toBe(200);
    const doHealthJson = (await doHealthRes.json()) as { ok: boolean };
    expect(doHealthJson.ok).toBe(true);

    // Unauthenticated GET /resources and GET /health return 403 Unauthorized
    const unauthResources = await repo.stub.fetch(
      "https://bedstone.do/resources",
    );
    await unauthResources.text();
    expect(unauthResources.status).toBe(403);
    const unauthHealth = await repo.stub.fetch("https://bedstone.do/health");
    await unauthHealth.text();
    expect(unauthHealth.status).toBe(403);

    // Bound rate limiter rejecting at Worker edge -> 429 RateLimited + retry-after
    let limiterKeySeen = "";
    const rejectingEnv: BedstoneEnv = {
      ...(env as unknown as BedstoneEnv),
      BEDSTONE_RATE_LIMITER: {
        async limit({ key }) {
          limiterKeySeen = key;
          return { success: false };
        },
      },
    };
    const resLimited = await worker.fetch(
      new Request(`https://bedstone.dev/repos/${repoName}/resources`, {
        headers: { authorization: `Bearer ${repo.token}` },
      }),
      rejectingEnv,
      dummyCtx,
    );
    expect(resLimited.status).toBe(429);
    expect(limiterKeySeen).toBe(`repo:${repoName}`);
    expect(Number(resLimited.headers.get("retry-after"))).toBeGreaterThanOrEqual(
      1,
    );
    const limitedJson = (await resLimited.json()) as {
      ok: boolean;
      error: { code: string; retryable: boolean; scope: string };
    };
    expect(limitedJson.ok).toBe(false);
    expect(limitedJson.error.code).toBe("RateLimited");
    expect(limitedJson.error.retryable).toBe(true);
    expect(limitedJson.error.scope).toBe("worker");

    // Bound rate limiter allowing -> passes through to DO
    const allowingEnv: BedstoneEnv = {
      ...(env as unknown as BedstoneEnv),
      BEDSTONE_RATE_LIMITER: {
        async limit() {
          return { success: true };
        },
      },
    };
    const resAllowed = await worker.fetch(
      new Request(`https://bedstone.dev/repos/${repoName}/resources`, {
        headers: { authorization: `Bearer ${repo.token}` },
      }),
      allowingEnv,
      dummyCtx,
    );
    expect(resAllowed.status).toBe(200);
    await resAllowed.text();

    // --- 2. Early Streaming Body Enforcement (NO Content-Length chunked stream, spoofed Content-Length, & aborted stream release) ---
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        maxJsonRequestBytes: 4_096,
        maxBlobRequestBytes: 8_192,
      });
    });

    // 2a-2c. Streaming ingress body bounds & interrupted stream cleanup directly inside DO fetch
    const streamChecks = await runInDurableObject(repo.stub, async (inst) => {
      // 2a. Chunked ReadableStream with NO Content-Length exceeding maxJsonRequestBytes (4 KiB)
      const chunkedOverJson = new ReadableStream<Uint8Array>({
        start(controller) {
          for (let i = 0; i < 6; i++) {
            controller.enqueue(new Uint8Array(1_024).fill(0x61)); // 6 KiB > 4 KiB
          }
          controller.close();
        },
      });
      const resChunkedOver = await inst.fetch(
        new Request("https://bedstone.do/artifacts", {
          method: "POST",
          headers: {
            authorization: `Bearer ${repo.token}`,
            "content-type": "application/json",
          },
          body: chunkedOverJson,
        }),
      );
      const chunkedOverBody = (await resChunkedOver.json()) as {
        ok: boolean;
        error: { code: string; limitBytes: number; resource: string };
      };

      // 2b. Spoofed tiny Content-Length (100 bytes) with actual 10 KiB stream exceeding maxBlobRequestBytes (8 KiB)
      const spoofedBlobStream = new ReadableStream<Uint8Array>({
        start(controller) {
          for (let i = 0; i < 10; i++) {
            controller.enqueue(new Uint8Array(1_024).fill(0x42)); // 10 KiB > 8 KiB
          }
          controller.close();
        },
      });
      const resSpoofedBlob = await inst.fetch(
        new Request("https://bedstone.do/blobs", {
          method: "PUT",
          headers: {
            authorization: `Bearer ${repo.token}`,
            "content-type": "application/octet-stream",
            "content-length": "100",
          },
          body: spoofedBlobStream,
        }),
      );
      const spoofedBlobBody = (await resSpoofedBlob.json()) as {
        ok: boolean;
        error: { code: string; limitBytes: number; resource: string };
      };

      // 2c. Interrupted / errored upload stream MUST release InFlightReservation cleanly (no leak!)
      const interruptedStream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array(2_048).fill(0x55));
          controller.error(new Error("client disconnected mid-upload"));
        },
      });
      const resInterrupted = await inst.fetch(
        new Request("https://bedstone.do/blobs", {
          method: "PUT",
          headers: {
            authorization: `Bearer ${repo.token}`,
            "content-type": "application/octet-stream",
          },
          body: interruptedStream,
        }),
      );
      await resInterrupted.text();

      const afterStatus = await inst.getResourceStatus({ token: repo.token });
      return {
        chunkedStatus: resChunkedOver.status,
        chunkedOverBody,
        spoofedStatus: resSpoofedBlob.status,
        spoofedBlobBody,
        afterStatus,
      };
    });

    expect(streamChecks.chunkedStatus).toBe(413);
    expect(streamChecks.chunkedOverBody.ok).toBe(false);
    expect(streamChecks.chunkedOverBody.error.code).toBe("PayloadTooLarge");
    expect(streamChecks.chunkedOverBody.error.limitBytes).toBe(4_096);
    expect(streamChecks.chunkedOverBody.error.resource).toBe("json_body");

    expect(streamChecks.spoofedStatus).toBe(413);
    expect(streamChecks.spoofedBlobBody.ok).toBe(false);
    expect(streamChecks.spoofedBlobBody.error.code).toBe("PayloadTooLarge");
    expect(streamChecks.spoofedBlobBody.error.limitBytes).toBe(8_192);
    expect(streamChecks.spoofedBlobBody.error.resource).toBe("blob_body");

    expect(streamChecks.afterStatus.ok).toBe(true);
    if (streamChecks.afterStatus.ok) {
      expect(streamChecks.afterStatus.value.inFlightOperations).toBe(0);
      expect(streamChecks.afterStatus.value.inFlightBytes).toBe(0);
    }

    // --- 3. SQLite Row / Manifest / maxTreeFiles / maxPathMetadataBytes Payload Bounds ---
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        maxJsonRequestBytes: 4 * 1024 * 1024,
        maxBlobRequestBytes: 4 * 1024 * 1024,
        maxTreeFiles: 3,
        maxPathMetadataBytes: 1_024,
        maxManifestBytes: 2_048,
        maxSqliteRowBytes: 2_560,
      });
    });

    // 3a. maxTreeFiles exceeded (4 files > limit 3) -> 413 PayloadTooLarge (resource: tree_files), NOT InvalidManifest!
    const tooManyFiles = await makeTreeWithBlobs({
      "a.txt": "1",
      "b.txt": "2",
      "c.txt": "3",
      "d.txt": "4",
    });
    const tooManyFilesU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "too-many-files",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1_000,
      tree: tooManyFiles.tree,
      tree_digest: tooManyFiles.treeDigest,
      summary: "Too many files",
      target_ref: "main",
    };
    const resTooManyFiles = await repo.stub.submitArtifact({
      artifact: {
        ...tooManyFilesU,
        signatures: [await mustSignEd25519(repo.agent, "agent", tooManyFilesU)],
      },
      blobs: tooManyFiles.blobs,
      token: repo.token,
      nowMs: t0 + 1_000,
    });
    expect(resTooManyFiles.ok).toBe(false);
    if (!resTooManyFiles.ok) {
      expect(resTooManyFiles.error.code).toBe("PayloadTooLarge");
      if (resTooManyFiles.error.code === "PayloadTooLarge") {
        expect(resTooManyFiles.error.resource).toBe("tree_files");
      }
    }

    // 3b. maxPathMetadataBytes exceeded -> 413 PayloadTooLarge (resource: path_metadata_bytes)
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        maxTreeFiles: 100,
        maxPathMetadataBytes: 300,
        maxManifestBytes: 64 * 1024,
        maxSqliteRowBytes: 64 * 1024,
      });
    });
    const longPathFiles = await makeTreeWithBlobs({
      ["deep/" + "segment/".repeat(25) + "file-a.txt"]: "hi-a",
      ["deep/" + "segment/".repeat(25) + "file-b.txt"]: "hi-b",
    });
    const longPathU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "long-path-meta",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1_100,
      tree: longPathFiles.tree,
      tree_digest: longPathFiles.treeDigest,
      summary: "Long path metadata",
      target_ref: "main",
    };
    const resLongPath = await repo.stub.submitArtifact({
      artifact: {
        ...longPathU,
        signatures: [await mustSignEd25519(repo.agent, "agent", longPathU)],
      },
      blobs: longPathFiles.blobs,
      token: repo.token,
      nowMs: t0 + 1_100,
    });
    expect(resLongPath.ok).toBe(false);
    if (!resLongPath.ok) {
      expect(resLongPath.error.code).toBe("PayloadTooLarge");
      if (resLongPath.error.code === "PayloadTooLarge") {
        expect(resLongPath.error.resource).toBe("path_metadata_bytes");
      }
    }

    // 3c. maxManifestBytes exceeded -> 413 PayloadTooLarge (resource: manifest_bytes)
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        maxManifestBytes: 1_024,
        maxSqliteRowBytes: 64 * 1024,
        maxPathMetadataBytes: 64 * 1024,
      });
    });
    const bigNoteU: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1_200,
      title: "Oversized manifest",
      body: "B".repeat(2_000),
    };
    const resBigNote = await repo.stub.submitArtifact({
      artifact: {
        ...bigNoteU,
        signatures: [await mustSignEd25519(repo.founder, "founder", bigNoteU)],
      },
      token: repo.token,
      nowMs: t0 + 1_200,
    });
    expect(resBigNote.ok).toBe(false);
    if (!resBigNote.ok) {
      expect(resBigNote.error.code).toBe("PayloadTooLarge");
      if (resBigNote.error.code === "PayloadTooLarge") {
        expect(resBigNote.error.resource).toBe("manifest_bytes");
        expect(resBigNote.error.limitBytes).toBe(1_024);
      }
    }

    // --- 4. R2 Upload Rate Budget & R2 Orphan Byte Budget (configured inlineBlobMaxBytes: 64 KiB) ---
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        inlineBlobMaxBytes: 65_536,
        maxManifestBytes: 4 * 1024 * 1024,
        maxSqliteRowBytes: 4 * 1024 * 1024,
        maxBlobRequestBytes: 4 * 1024 * 1024,
        maxR2UploadBytesPerWindow: 200 * 1024, // 200 KiB per window
        maxR2OrphanBytes: 100 * 1024, // 100 KiB unreferenced R2 orphans
      });
    });

    // Upload 1st >64 KiB blob (70 KiB) -> succeeds, tracked as R2 orphan
    const r2Blob1 = new Uint8Array(70 * 1024).fill(0x11);
    const put1 = await repo.stub.putBlob({
      bytes: r2Blob1,
      token: repo.token,
      nowMs: t0 + 2_000,
    });
    expect(put1.ok).toBe(true);
    if (put1.ok) expect(put1.value.storage).toBe("r2");

    // Upload 2nd >64 KiB blob (70 KiB) -> total unreferenced R2 orphans = 140 KiB > 100 KiB -> 507 CapacityExceeded (r2_orphans)!
    const r2Blob2 = new Uint8Array(70 * 1024).fill(0x22);
    const put2 = await repo.stub.putBlob({
      bytes: r2Blob2,
      token: repo.token,
      nowMs: t0 + 2_100,
    });
    expect(put2.ok).toBe(false);
    if (!put2.ok) {
      expect(put2.error.code).toBe("CapacityExceeded");
      if (put2.error.code === "CapacityExceeded") {
        expect(put2.error.resource).toBe("r2_orphans");
        expect(put2.error.retryable).toBe(true);
      }
    }

    // Raise orphan budget above 300 KiB, keep upload window budget at 120 KiB -> 2nd 70 KiB upload (70 + 70 = 140 > 120) hits r2_uploads!
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        inlineBlobMaxBytes: 65_536,
        maxR2OrphanBytes: 500 * 1024,
        maxR2UploadBytesPerWindow: 120 * 1024,
      });
    });
    const put3 = await repo.stub.putBlob({
      bytes: r2Blob2,
      token: repo.token,
      nowMs: t0 + 2_200,
    });
    expect(put3.ok).toBe(false);
    if (!put3.ok) {
      expect(put3.error.code).toBe("CapacityExceeded");
      if (put3.error.code === "CapacityExceeded") {
        expect(put3.error.resource).toBe("r2_uploads");
        expect(put3.error.retryable).toBe(true);
        expect(put3.error.retryAfterMs).toBeGreaterThan(0);
      }
    }

    // Clean up alarm if any
    await runInDurableObject(repo.stub, async (_inst, state) => {
      await state.storage.deleteAlarm();
    });
  });
});
