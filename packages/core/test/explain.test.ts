import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  EXPLAIN_SCHEMA_VERSION,
  FORMAT_VERSION,
  computeTreeDigest,
  createMemoryBlobStore,
  decodeBundle,
  digestManifest,
  explainArtifact,
  formatBedstoneId,
  generateEd25519KeyPair,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  verifyArtifact,
  verifyRepository,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type CommitManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "../src/index.js";

const REPO_ROOT = resolve(process.cwd());
const CONFORMANCE_FIXTURES = resolve(REPO_ROOT, "conformance/v0.2/fixtures");
const REFUND_ID = "bedstone:60a4d6db8addd84ac8cac2bcb1fbc8e6acb49395589e3dc03d2535dce9f3d8ef";
const REFUND_STAGE = "2cd64ac41b44123701968543c462ba1e5b3101c3936adaec2abf59ff68fed570";
const REFUND_PROMOTE = "97ceeedb5014a4584f12ea9499d9f89732bf71a626ce43ba22ff701e6a6dd2db";
const REFUND_REJECT = "fefc6fb6d4c320875b09beb02838447add975776e7ff75ef7e6076755d348568";

async function loadFixture(name: string, expectedId = REFUND_ID) {
  const raw = readFileSync(resolve(CONFORMANCE_FIXTURES, `${name}.ndjson`), "utf8");
  const dec = await decodeBundle(raw);
  expect(dec.ok).toBe(true);
  if (!dec.ok) throw new Error(dec.error.message);
  const ver = await verifyRepository(
    {
      expectedBedstoneId: expectedId,
      artifacts: dec.value.records.map((r) => ({
        rawJson: r.rawJson,
        expectedDigest: r.digest,
      })),
    },
    { verifyBlobs: true, ports: { blobs: dec.value.blobStore } },
  );
  expect(ver.ok).toBe(true);
  if (!ver.ok) throw new Error(ver.error.message);
  return { decoded: dec.value, state: ver.value };
}

async function makeTree(files: Record<string, string | Uint8Array>) {
  const blobs = new Map<string, Uint8Array>();
  const tree: Record<string, { sha256: string; size: number; mode: string }> = {};
  for (const [p, content] of Object.entries(files)) {
    const bytes = content instanceof Uint8Array ? content : utf8Encode(content);
    const sha = await sha256Hex(bytes);
    blobs.set(sha, bytes);
    tree[p] = { sha256: sha, size: bytes.byteLength, mode: "100644" };
  }
  const td = await computeTreeDigest(tree);
  if (!td.ok) throw new Error(td.error.message);
  return { tree, treeDigest: td.value, blobs };
}

async function signArt<T extends Record<string, unknown>>(
  key: CryptoKey,
  signerId: string,
  unsigned: T,
) {
  const sig = await signArtifactEd25519(key, signerId, unsigned as never);
  if (!sig.ok) throw new Error(sig.error.message);
  const signed = { ...unsigned, signatures: [sig.value] } as unknown as SignedArtifact;
  const dig = await digestManifest(signed as unknown as Record<string, unknown>);
  if (!dig.ok) throw new Error(dig.error.message);
  return { signed, digest: dig.value };
}

describe("@bedstone/core explainArtifact & enriched QuorumNotMet", () => {
  it("matches the refund gated.ndjson contract exactly and stays deterministic across BlobStore/Map/Record", async () => {
    const { decoded, state } = await loadFixture("gated");
    const asOfMs = 1798646613974;
    const blobRecord: Record<string, Uint8Array> = {};
    for (const [k, v] of decoded.blobs.entries()) blobRecord[k] = v;

    const rStore = await explainArtifact({
      state,
      blobs: decoded.blobStore,
      subject: REFUND_STAGE,
      asOfMs,
      source: "bundle",
      expectedId: REFUND_ID,
    });
    const rMap = await explainArtifact({
      state,
      blobs: decoded.blobs,
      subject: REFUND_STAGE,
      asOfMs,
      source: "bundle",
      expectedId: REFUND_ID,
    });
    const rRec = await explainArtifact({
      state,
      blobs: blobRecord,
      subject: REFUND_STAGE,
      asOfMs,
      source: "bundle",
      expectedId: REFUND_ID,
    });

    expect(rStore.ok && rMap.ok && rRec.ok).toBe(true);
    if (!rStore.ok || !rMap.ok || !rRec.ok) return;

    expect(rStore.value).toEqual(rMap.value);
    expect(rStore.value).toEqual(rRec.value);
    expect(rStore.value.schemaVersion).toBe(EXPLAIN_SCHEMA_VERSION);
    expect(rStore.value.subject.kind).toBe("stage");
    expect(rStore.value.subject.digest).toBe(REFUND_STAGE);
    expect(rStore.value.subject.targetRef).toBe("main");
    expect(rStore.value.subject.authorIds).toEqual(["proposal-agent"]);
    expect(rStore.value.basis.evaluation).toBe("open_stage");
    expect(rStore.value.basis.stagePolicy).not.toBe(rStore.value.basis.evaluatedPolicy);
    expect(rStore.value.basis.policySignerIds).toEqual(["founder"]);
    expect(rStore.value.basis.headMatchesBase).toBe(true);
    expect(rStore.value.status).toBe("awaiting_approval");
    expect(rStore.value.changes).toEqual([
      {
        path: "refunds.json",
        pointer: "/automatic_refund_limit_usd",
        before: 200,
        after: 500,
        beforeSha256: "49cb6cb6d07d75f98a4f1688f1efc60d3a6d699554b415bba5de40764c22152a",
        afterSha256: "ac3b2be571a5073a187975cd944a1e42fbe0009282987803482833254cc86111",
      },
    ]);
    expect(rStore.value.gates).toEqual([
      {
        scope: "finance",
        required: 1,
        achieved: 0,
        satisfied: false,
        distinctFromAuthor: true,
        requireWebAuthn: false,
        deviceBoundOnly: false,
        approvalDigests: [],
        rejectionDigests: [],
      },
    ]);
    expect(rStore.value.nextActions).toEqual([{ kind: "request_approval", scope: "finance" }]);
    expect(rStore.value.evidenceGaps).toEqual([]);
    expect(rStore.value.truncated).toBe(false);
    expect(rStore.value.extensions).toEqual({});
  });

  it("keeps historical promotion explain 100% byte-for-byte intact after later policy updates on ref policy OR ref main", async () => {
    const founder = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const finance = await generateEd25519KeyPair();
    const legal = await generateEd25519KeyPair();
    const operator = await generateEd25519KeyPair();
    const T0 = 1798646600000;

    const t0 = await makeTree({ "refunds.json": JSON.stringify({ automatic_refund_limit_usd: 200 }) + "\n" });
    const t1 = await makeTree({ "refunds.json": JSON.stringify({ automatic_refund_limit_usd: 500 }) + "\n" });
    const blobs = createMemoryBlobStore(new Map([...t0.blobs, ...t1.blobs]));

    const basePolicy: Policy = {
      signers: {
        founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter", "steward"] },
        agent: { id: "agent", algorithm: "ed25519", public_key: agent.publicKeyBase64Url, roles: ["stage"] },
        finance: { id: "finance", algorithm: "ed25519", public_key: finance.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["finance"] },
        legal: { id: "legal", algorithm: "ed25519", public_key: legal.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["legal"] },
        operator: { id: "operator", algorithm: "ed25519", public_key: operator.publicKeyBase64Url, roles: ["steward"] },
      },
      promotionQuorum: { k: 1 },
      approvalGates: [{ scope: "finance", k: 1, distinctFromAuthor: true }],
      approvalGateExecutorRoles: ["steward"],
    };

    const inc = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: T0,
      rp_id: "example.com",
      allowed_origins: ["https://example.com"],
      policy: basePolicy,
      initial_tree: t0.tree,
      tree_digest: t0.treeDigest,
    } satisfies InceptionManifestUnsigned);
    const bedstoneId = formatBedstoneId(inc.digest);

    const st = await signArt(agent.privateKey, "agent", {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: inc.digest,
      stage_id: "s-1",
      base_commit: inc.digest,
      parents: [inc.digest],
      signed_at: T0 + 1000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "Raise limit",
      target_ref: "main",
    } satisfies StageManifestUnsigned);

    const app = await signArt(finance.privateKey, "finance", {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: inc.digest,
      parents: [inc.digest],
      signed_at: T0 + 2000,
      target_digest: st.digest,
      decision: "approved",
      scope: "finance",
    } satisfies ApprovalManifestUnsigned);

    const promo = await signArt(operator.privateKey, "operator", {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [inc.digest],
      policy_ref: inc.digest,
      signed_at: T0 + 3000,
      stage_digest: st.digest,
      approval_digests: [app.digest],
      tree_digest: t1.treeDigest,
    } satisfies PromoteManifestUnsigned);

    const beforeState = await verifyRepository(
      { artifacts: [inc.signed, st.signed, app.signed, promo.signed] },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(beforeState.ok).toBe(true);
    if (!beforeState.ok) return;

    const expBeforePromote = await explainArtifact({
      state: beforeState.value,
      blobs,
      subject: promo.digest,
      asOfMs: T0 + 10_000,
      source: "local",
      expectedId: bedstoneId,
    });
    const expBeforeStage = await explainArtifact({
      state: beforeState.value,
      blobs,
      subject: st.digest,
      asOfMs: T0 + 10_000,
      source: "local",
      expectedId: bedstoneId,
    });
    expect(expBeforePromote.ok && expBeforeStage.ok).toBe(true);
    if (!expBeforePromote.ok || !expBeforeStage.ok) return;

    // Now append a stricter policy directly onto ref: "main" adding a legal gate!
    const stricterPolicy: Policy = {
      ...basePolicy,
      approvalGates: [
        { scope: "finance", k: 1, distinctFromAuthor: true },
        { scope: "legal", k: 1, distinctFromAuthor: true },
      ],
    };
    const polMain = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [promo.digest],
      policy_ref: inc.digest,
      signed_at: T0 + 5000,
      policy: stricterPolicy,
      reason: "Add legal gate on main after promotion",
    } satisfies PolicyManifestUnsigned);

    const afterState = await verifyRepository(
      { artifacts: [inc.signed, st.signed, app.signed, promo.signed, polMain.signed] },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(afterState.ok).toBe(true);
    if (!afterState.ok) return;

    const expAfterPromote = await explainArtifact({
      state: afterState.value,
      blobs,
      subject: promo.digest,
      asOfMs: T0 + 10_000,
      source: "local",
      expectedId: bedstoneId,
    });
    const expAfterStage = await explainArtifact({
      state: afterState.value,
      blobs,
      subject: st.digest,
      asOfMs: T0 + 10_000,
      source: "local",
      expectedId: bedstoneId,
    });
    expect(expAfterPromote.ok && expAfterStage.ok).toBe(true);
    if (!expAfterPromote.ok || !expAfterStage.ok) return;

    // Historical promotion conclusions MUST be 100% byte-for-byte identical!
    expect(JSON.stringify(expAfterPromote.value)).toBe(JSON.stringify(expBeforePromote.value));
    expect(JSON.stringify(expAfterStage.value)).toBe(JSON.stringify(expBeforeStage.value));
    expect(expAfterPromote.value.nextActions).toEqual([]);
  });

  it("explains surviving decision after GC (rejected-gc) without fabricating GC reasons, and fails closed on tampered blobs", async () => {
    const { decoded, state } = await loadFixture("rejected-gc");
    const exp = await explainArtifact({
      state,
      blobs: decoded.blobStore,
      subject: REFUND_REJECT,
      asOfMs: 1798646614106,
      source: "bundle",
      expectedId: REFUND_ID,
    });
    expect(exp.ok).toBe(true);
    if (!exp.ok) return;
    expect(exp.value.status).toBe("target_unavailable");
    expect(exp.value.changes).toEqual([]);
    expect(exp.value.decision?.verdict).toBe("rejected");
    expect(exp.value.decision?.comment).toBe("declined-in-pilot");
    expect(exp.value.decision?.targetPresent).toBe(false);
    expect(exp.value.decision?.survivingRef?.ref).toBe("main");
    expect(exp.value.decision?.survivingRef?.files[0]?.json).toEqual({
      automatic_refund_limit_usd: 200,
    });
    expect(exp.value.evidenceGaps[0]?.code).toBe("target_unavailable");
    expect(exp.value.evidenceGaps[0]?.message).not.toMatch(/garbage|gc|evict|deleted/i);

    // Tampered blob MUST fail closed with DigestMismatch!
    const badBlobs = new Map(decoded.blobs);
    const sha = "49cb6cb6d07d75f98a4f1688f1efc60d3a6d699554b415bba5de40764c22152a";
    badBlobs.set(sha, utf8Encode('{"automatic_refund_limit_usd":999}\n'));
    const tampered = await explainArtifact({
      state,
      blobs: badBlobs,
      subject: REFUND_REJECT,
      asOfMs: 1798646614106,
      source: "bundle",
      expectedId: REFUND_ID,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) {
      expect(tampered.error.code).toBe("DigestMismatch");
    }
  });

  it("handles JSON diff edge cases (RFC 6901, oversized, invalid JSON, binary, text patch, maxChanges) and all other artifact kinds", async () => {
    const founder = await generateEd25519KeyPair();
    const T0 = 1798646600000;
    const hugeJson = JSON.stringify({ data: "x".repeat(70_000) });
    const badJsonBefore = "{not valid json v1\n";
    const badJsonAfter = "{not valid json v2\n";
    const t0 = await makeTree({
      "a.json": JSON.stringify({ "k~1": { "k/2": 1 }, arr: [1, 2], drop: true }) + "\n",
      "huge.json": hugeJson,
      "malformed.json": badJsonBefore,
      "format-only.json": '{"x": 1}\n',
      "bin.dat": new Uint8Array([0xff, 0xfe, 0x00, 0x01]),
    });
    const t1 = await makeTree({
      "a.json": JSON.stringify({ "k~1": { "k/2": 2 }, arr: [1, 3, 4], add: "ok" }) + "\n",
      "huge.json": JSON.stringify({ data: "y".repeat(70_000) }),
      "malformed.json": badJsonAfter,
      "format-only.json": '{\n  "x": 1\n}\n',
      "bin.dat": new Uint8Array([0xff, 0xfe, 0x00, 0x02]),
      "added.json": '{"fresh":true}\n',
    });
    const blobs = createMemoryBlobStore(new Map([...t0.blobs, ...t1.blobs]));

    const inc = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: T0,
      rp_id: "example.com",
      allowed_origins: ["https://example.com"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter", "steward", "contributor", "stage", "approver"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: t0.tree,
      tree_digest: t0.treeDigest,
    } satisfies InceptionManifestUnsigned);
    const bedstoneId = formatBedstoneId(inc.digest);

    const commit = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [inc.digest],
      policy_ref: inc.digest,
      signed_at: T0 + 1000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      message: "Mixed file changes",
    } satisfies CommitManifestUnsigned);

    const ticket = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "ticket_delta",
      bedstone_id: bedstoneId,
      policy_ref: inc.digest,
      parents: [commit.digest],
      signed_at: T0 + 2000,
      ticket_id: "T-1",
      title: "Review limits",
      status: "open",
    } satisfies TicketDeltaManifestUnsigned);

    const note = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: bedstoneId,
      policy_ref: inc.digest,
      parents: [commit.digest],
      signed_at: T0 + 3000,
      title: "Ops note",
      body: "Recorded baseline",
      tags: ["ops"],
    } satisfies NoteManifestUnsigned);

    const alertOpen = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "alert",
      bedstone_id: bedstoneId,
      policy_ref: inc.digest,
      parents: [commit.digest],
      signed_at: T0 + 4000,
      severity: "high",
      code: "DRIFT",
      message: "Check drift",
      target_digests: [commit.digest],
    } satisfies AlertManifestUnsigned);

    const alertResolve = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "alert",
      bedstone_id: bedstoneId,
      policy_ref: inc.digest,
      parents: [commit.digest],
      signed_at: T0 + 5000,
      severity: "info",
      code: "DRIFT_RESOLVED",
      message: "Resolved",
      target_digests: [commit.digest],
      resolves_alert: alertOpen.digest,
    } satisfies AlertManifestUnsigned);

    const ver = await verifyRepository(
      {
        artifacts: [
          inc.signed,
          commit.signed,
          ticket.signed,
          note.signed,
          alertOpen.signed,
          alertResolve.signed,
        ],
      },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(ver.ok).toBe(true);
    if (!ver.ok) return;

    const expCommit = await explainArtifact({
      state: ver.value,
      blobs,
      subject: commit.digest,
      asOfMs: T0 + 6000,
      source: "local",
    });
    expect(expCommit.ok).toBe(true);
    if (!expCommit.ok) return;
    expect(expCommit.value.basis.evaluation).toBe("historical_commit");
    expect(expCommit.value.status).toBe("committed");
    expect(expCommit.value.truncated).toBe(true); // huge.json > 64 KiB
    expect(expCommit.value.changes.find((c) => c.path === "a.json" && c.pointer === "/k~01/k~12")).toMatchObject({
      before: 1,
      after: 2,
    });
    expect(expCommit.value.changes.find((c) => c.path === "added.json")).toMatchObject({
      pointer: "",
      after: { fresh: true },
    });
    expect(expCommit.value.changes.find((c) => c.path === "huge.json")?.omittedReason).toBe("oversized");
    expect(expCommit.value.changes.find((c) => c.path === "bin.dat")?.omittedReason).toBe("binary");
    expect(expCommit.value.changes.find((c) => c.path === "malformed.json")?.patch).toContain("-{not valid json v1");
    expect(expCommit.value.changes.find((c) => c.path === "format-only.json")?.patch).toContain('-{"x": 1}');

    const expTicket = await explainArtifact({ state: ver.value, blobs, subject: ticket.digest, asOfMs: T0 + 6000, source: "local" });
    const expNote = await explainArtifact({ state: ver.value, blobs, subject: note.digest, asOfMs: T0 + 6000, source: "local" });
    const expAlert = await explainArtifact({ state: ver.value, blobs, subject: alertOpen.digest, asOfMs: T0 + 6000, source: "local" });
    expect(expTicket.ok && expTicket.value.status === "recorded").toBe(true);
    expect(expNote.ok && expNote.value.status === "recorded").toBe(true);
    expect(expAlert.ok && expAlert.value.status === "resolved").toBe(true);
  });

  it("enriches live QuorumNotMet errors across multi-gate, executor, and ungated promotion quorum failures", async () => {
    const founder = await generateEd25519KeyPair();
    const promoter2 = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const finance = await generateEd25519KeyPair();
    const security = await generateEd25519KeyPair();
    const operator = await generateEd25519KeyPair();
    const T0 = 1798646600000;

    const t0 = await makeTree({ "a.json": '{"v":1}\n' });
    const t1 = await makeTree({ "a.json": '{"v":2}\n' });
    const blobs = createMemoryBlobStore(new Map([...t0.blobs, ...t1.blobs]));

    const gatedPolicy: Policy = {
      signers: {
        founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
        promoter2: { id: "promoter2", algorithm: "ed25519", public_key: promoter2.publicKeyBase64Url, roles: ["promoter"] },
        agent: { id: "agent", algorithm: "ed25519", public_key: agent.publicKeyBase64Url, roles: ["stage"] },
        finance: { id: "finance", algorithm: "ed25519", public_key: finance.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["finance"] },
        security: { id: "security", algorithm: "ed25519", public_key: security.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["security"] },
        operator: { id: "operator", algorithm: "ed25519", public_key: operator.publicKeyBase64Url, roles: ["steward"] },
      },
      promotionQuorum: { k: 1, roles: ["promoter"] },
      approvalGates: [
        { scope: "security", k: 1, distinctFromAuthor: true },
        { scope: "finance", k: 1, distinctFromAuthor: true },
      ],
      approvalGateExecutorRoles: ["steward"],
    };

    const inc = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: T0,
      rp_id: "example.com",
      allowed_origins: ["https://example.com"],
      policy: gatedPolicy,
      initial_tree: t0.tree,
      tree_digest: t0.treeDigest,
    } satisfies InceptionManifestUnsigned);
    const bedstoneId = formatBedstoneId(inc.digest);

    const st = await signArt(agent.privateKey, "agent", {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: inc.digest,
      stage_id: "multi-gate",
      base_commit: inc.digest,
      parents: [inc.digest],
      signed_at: T0 + 1000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "Update v",
      target_ref: "main",
    } satisfies StageManifestUnsigned);

    const stateRes = await verifyRepository(
      { artifacts: [inc.signed, st.signed] },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(stateRes.ok).toBe(true);
    if (!stateRes.ok) return;

    // 1. Multi-gate failure: BOTH security and finance appear in unmetGates & nextActions!
    const badPromo = await signArt(operator.privateKey, "operator", {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [inc.digest],
      policy_ref: inc.digest,
      signed_at: T0 + 2000,
      stage_digest: st.digest,
      tree_digest: t1.treeDigest,
    } satisfies PromoteManifestUnsigned);

    const failMulti = await verifyArtifact(
      { artifact: badPromo.signed, state: stateRes.value },
      { mode: "offline", verifyBlobs: true, ports: { blobs } },
    );
    expect(failMulti.ok).toBe(false);
    if (!failMulti.ok) {
      expect(failMulti.error.code).toBe("QuorumNotMet");
      if (failMulti.error.code === "QuorumNotMet") {
        expect(failMulti.error.stageDigest).toBe(st.digest);
        expect(failMulti.error.evaluatedPolicy).toBe(inc.digest);
        expect(failMulti.error.unmetGates).toEqual([
          { scope: "security", required: 1, achieved: 0, distinctFromAuthor: true },
          { scope: "finance", required: 1, achieved: 0, distinctFromAuthor: true },
        ]);
        expect(failMulti.error.nextActions).toEqual([
          { kind: "request_approval", scope: "security" },
          { kind: "request_approval", scope: "finance" },
        ]);
      }
    }

    // 2. Ungated promotionQuorum k=2 with 1 promoter signature
    const ungatedPolicy: Policy = {
      signers: gatedPolicy.signers,
      promotionQuorum: { k: 2, roles: ["promoter"] },
    };
    const incUngatedUnsigned: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: T0,
      rp_id: "example.com",
      allowed_origins: ["https://example.com"],
      policy: ungatedPolicy,
      initial_tree: t0.tree,
      tree_digest: t0.treeDigest,
    };
    const sigFounder = await signArtifactEd25519(founder.privateKey, "founder", incUngatedUnsigned);
    const sigPromoter2 = await signArtifactEd25519(promoter2.privateKey, "promoter2", incUngatedUnsigned);
    if (!sigFounder.ok || !sigPromoter2.ok) throw new Error("Failed signing k=2 inception");
    const incUngatedSigned = { ...incUngatedUnsigned, signatures: [sigFounder.value, sigPromoter2.value] } as SignedArtifact;
    const incUngatedDig = await digestManifest(incUngatedSigned as unknown as Record<string, unknown>);
    if (!incUngatedDig.ok) throw new Error(incUngatedDig.error.message);
    const incUngated = { signed: incUngatedSigned, digest: incUngatedDig.value };
    const idU = formatBedstoneId(incUngated.digest);
    const stU = await signArt(agent.privateKey, "agent", {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: idU,
      policy_ref: incUngated.digest,
      stage_id: "ungated-1",
      base_commit: incUngated.digest,
      parents: [incUngated.digest],
      signed_at: T0 + 1000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "Update v",
      target_ref: "main",
    } satisfies StageManifestUnsigned);
    const stateU = await verifyRepository(
      { artifacts: [incUngated.signed, stU.signed] },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(stateU.ok).toBe(true);
    if (!stateU.ok) return;

    const singleSigPromo = await signArt(founder.privateKey, "founder", {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: idU,
      ref: "main",
      parents: [incUngated.digest],
      policy_ref: incUngated.digest,
      signed_at: T0 + 2000,
      stage_digest: stU.digest,
      tree_digest: t1.treeDigest,
    } satisfies PromoteManifestUnsigned);
    const failUngated = await verifyArtifact(
      { artifact: singleSigPromo.signed, state: stateU.value },
      { mode: "offline", verifyBlobs: true, ports: { blobs } },
    );
    expect(failUngated.ok).toBe(false);
    if (!failUngated.ok && failUngated.error.code === "QuorumNotMet") {
      expect(failUngated.error.stageDigest).toBe(stU.digest);
      expect(failUngated.error.evaluatedPolicy).toBe(incUngated.digest);
      expect(failUngated.error.unmetGates).toEqual([]);
      expect(failUngated.error.nextActions).toEqual([
        { kind: "collect_quorum_signatures", required: 2, achieved: 1, roles: ["promoter"] },
      ]);
    }
  });

  it("keeps tools.json and site/public/schemas/tools-v0.json synced with bedstone_explain & ExplainResult", () => {
    const coreToolsRaw = readFileSync(resolve(REPO_ROOT, "packages/core/tools.json"), "utf8");
    const siteToolsRaw = readFileSync(resolve(REPO_ROOT, "site/public/schemas/tools-v0.json"), "utf8");
    expect(siteToolsRaw).toBe(coreToolsRaw);

    const catalog = JSON.parse(coreToolsRaw) as {
      version: string;
      $defs: Record<string, { properties?: Record<string, unknown>; required?: string[] }>;
      tools: Array<{ name: string; inputSchema: { required?: string[] }; outputSchema?: { $ref?: string } }>;
    };
    expect(catalog.version).toBe("0.2.0");
    const explainTool = catalog.tools.find((t) => t.name === "bedstone_explain");
    expect(explainTool).toBeTruthy();
    expect(explainTool?.inputSchema.required).toEqual(["subject"]);
    expect(explainTool?.outputSchema?.$ref).toBe("#/$defs/ExplainResult");
    expect(catalog.$defs["ExplainResult"]?.required).toContain("schemaVersion");
    expect(catalog.$defs["BedstoneError"]?.properties?.["unmetGates"]).toBeTruthy();
    expect(catalog.$defs["BedstoneError"]?.properties?.["nextActions"]).toBeTruthy();
  });
});
