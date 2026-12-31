import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  digestManifest,
  formatBedstoneId,
  sha256Hex,
  utf8Encode,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type CommitManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import type {
  DiffResponse,
  HistoryResponse,
  ListFilesResponse,
  RefsSummaryResponse,
  RepoStateResponse,
  RepoStateWithoutTreesResponse,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeLargeTextBlob,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

function encodeBlobMap(
  blobs: Record<string, Uint8Array>,
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(blobs).map(([sha, bytes]) => [sha, bytesToBase64Url(bytes)]),
  );
}

async function setupRichRepo(repoKey: string) {
  const t0 = Date.now() - 10_000;
  const founder = await generateEd25519KeyPair();
  const agent = await generateEd25519KeyPair();

  const binaryBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0xfe, 0xff, 0x01, 0x02]);
  const r2Bytes = makeLargeTextBlob("ergonomics-r2", 270_000);

  const initialFiles = await makeTreeWithBlobs({
    "SPEC.md": "# Bedstone v0.1 Spec\n",
    "seedspec.yaml": "name: v01-demo\nversion: 1\n",
    "bundled/sub/a.md": "Sub A\n",
    "bundled/sub/b.md": "Sub B\n",
    "bundled/sub/bin.dat": binaryBytes,
    "bundled/sub/large.bin": r2Bytes,
    "bundled/other/c.md": "Other C\n",
    "special/100%_test/x.txt": "Literal percent & underscore\n",
    "special/100x_test/y.txt": "Should not match 100%_test prefix\n",
  });

  const incUnsigned: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: t0,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "steward", "contributor", "observer", "approver"],
        },
        agent: {
          id: "agent",
          algorithm: "ed25519",
          public_key: agent.publicKeyBase64Url,
          roles: ["stage", "contributor"],
        },
      },
      promotionQuorum: { k: 1 },
    },
    initial_tree: initialFiles.tree,
    tree_digest: initialFiles.treeDigest,
  };
  const incArtifact = {
    ...incUnsigned,
    signatures: [await mustSignEd25519(founder, "founder", incUnsigned)],
  };
  const incDigestRes = await digestManifest(
    incArtifact as unknown as Record<string, unknown>,
  );
  if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
  const incDigest = incDigestRes.value;
  const bedstoneId = formatBedstoneId(incDigest);

  const readToken = await mintTestToken(bedstoneId, ["read"], {
    keyId: "reader",
    ttlMs: 300_000,
  });
  const fullToken = await mintTestToken(
    bedstoneId,
    ["read", "stage", "append", "promote"],
    { keyId: "founder", ttlMs: 300_000 },
  );
  const agentToken = await mintTestToken(bedstoneId, ["stage", "append"], {
    keyId: "agent",
    ttlMs: 300_000,
  });

  const baseUrl = `https://bedstone.test/repos/${repoKey}`;
  const postArtifact = async (
    path: string,
    artifact: unknown,
    blobs?: Record<string, Uint8Array>,
    token = fullToken,
  ): Promise<string> => {
    const res = await SELF.fetch(`${baseUrl}${path}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        artifact,
        ...(blobs ? { blobs: encodeBlobMap(blobs) } : {}),
      }),
    });
    if (res.status !== 201) {
      throw new Error(`POST ${path} failed (${res.status}): ${await res.text()}`);
    }
    const body = (await res.json()) as { ok: true; value: { digest: string } };
    return body.value.digest;
  };

  await postArtifact("/inception", incArtifact, initialFiles.blobs);

  // Append policy update on main (non-tree committed artifact for parent-walking diff test)
  const policyUnsigned: PolicyManifestUnsigned = {
    format: 1,
    kind: "policy",
    bedstone_id: bedstoneId,
    ref: "main",
    parents: [incDigest],
    signed_at: t0 + 100,
    policy: incUnsigned.policy,
    reason: "Confirm v0.1 policy",
  };
  const policyDigest = await postArtifact("/artifacts", {
    ...policyUnsigned,
    signatures: [await mustSignEd25519(founder, "founder", policyUnsigned)],
  });

  // Stage v2 & promote to main
  const v2Files = await makeTreeWithBlobs({
    "SPEC.md": "# Bedstone v0.1 Spec (v2)\n",
    "seedspec.yaml": "name: v01-demo\nversion: 2\n",
    "bundled/sub/a.md": "Sub A\n",
    "bundled/sub/b.md": "Sub B updated\n",
    "bundled/sub/bin.dat": binaryBytes,
    "bundled/sub/large.bin": r2Bytes,
    "bundled/sub/d.md": "Sub D added\n",
    "special/100%_test/x.txt": "Literal percent & underscore\n",
    "special/100x_test/y.txt": "Should not match 100%_test prefix\n",
  });
  const stageV2Unsigned: StageManifestUnsigned = {
    format: 1,
    kind: "stage",
    bedstone_id: bedstoneId,
    policy_ref: policyDigest,
    stage_id: "stage-v2",
    base_commit: policyDigest,
    parents: [policyDigest],
    signed_at: t0 + 200,
    tree: v2Files.tree,
    tree_digest: v2Files.treeDigest,
    summary: "Propose v2 updates",
    target_ref: "main",
  };
  const stageV2Digest = await postArtifact(
    "/artifacts",
    {
      ...stageV2Unsigned,
      signatures: [await mustSignEd25519(agent, "agent", stageV2Unsigned)],
    },
    v2Files.blobs,
    agentToken,
  );

  const promoteV2Unsigned: PromoteManifestUnsigned = {
    format: 1,
    kind: "promote",
    bedstone_id: bedstoneId,
    ref: "main",
    parents: [policyDigest],
    signed_at: t0 + 300,
    stage_digest: stageV2Digest,
    tree_digest: v2Files.treeDigest,
    message: "Promote v2 to main",
  };
  const promoteV2Digest = await postArtifact("/artifacts", {
    ...promoteV2Unsigned,
    signatures: [await mustSignEd25519(founder, "founder", promoteV2Unsigned)],
  });

  // Create a second ref "release" via direct commit
  const relFiles = await makeTreeWithBlobs({
    "SPEC.md": "# Bedstone v0.1 Release\n",
  });
  const relCommitUnsigned: CommitManifestUnsigned = {
    format: 1,
    kind: "commit",
    bedstone_id: bedstoneId,
    ref: "release",
    parents: [promoteV2Digest],
    signed_at: t0 + 350,
    tree: relFiles.tree,
    tree_digest: relFiles.treeDigest,
    message: "Cut release branch",
  };
  const relCommitDigest = await postArtifact(
    "/artifacts",
    {
      ...relCommitUnsigned,
      signatures: [await mustSignEd25519(founder, "founder", relCommitUnsigned)],
    },
    relFiles.blobs,
  );

  // Leave one open stage
  const openStageFiles = await makeTreeWithBlobs({
    "SPEC.md": "# Bedstone v0.1 Spec (open stage)\n",
    "seedspec.yaml": "name: v01-demo\nversion: 2\n",
  });
  const openStageUnsigned: StageManifestUnsigned = {
    format: 1,
    kind: "stage",
    bedstone_id: bedstoneId,
    policy_ref: policyDigest,
    stage_id: "open-stage-1",
    base_commit: promoteV2Digest,
    parents: [promoteV2Digest],
    signed_at: t0 + 400,
    tree: openStageFiles.tree,
    tree_digest: openStageFiles.treeDigest,
    summary: "Open draft proposal",
    target_ref: "main",
  };
  const openStageDigest = await postArtifact(
    "/artifacts",
    {
      ...openStageUnsigned,
      signatures: [await mustSignEd25519(agent, "agent", openStageUnsigned)],
    },
    openStageFiles.blobs,
    agentToken,
  );

  // Append ticket, note, alert, approval
  const ticketUnsigned: TicketDeltaManifestUnsigned = {
    format: 1,
    kind: "ticket_delta",
    bedstone_id: bedstoneId,
    policy_ref: policyDigest,
    parents: [promoteV2Digest],
    signed_at: t0 + 410,
    ticket_id: "REV-101",
    title: "Review v0.1 ergonomics",
    status: "open",
  };
  await postArtifact(
    "/artifacts",
    {
      ...ticketUnsigned,
      signatures: [await mustSignEd25519(agent, "agent", ticketUnsigned)],
    },
    undefined,
    agentToken,
  );

  const noteUnsigned: NoteManifestUnsigned = {
    format: 1,
    kind: "note",
    bedstone_id: bedstoneId,
    policy_ref: policyDigest,
    parents: [promoteV2Digest],
    signed_at: t0 + 420,
    title: "Hydration note",
    body: "Prefix batching verified",
    tags: ["v01"],
  };
  await postArtifact(
    "/artifacts",
    {
      ...noteUnsigned,
      signatures: [await mustSignEd25519(agent, "agent", noteUnsigned)],
    },
    undefined,
    agentToken,
  );

  const alertUnsigned: AlertManifestUnsigned = {
    format: 1,
    kind: "alert",
    bedstone_id: bedstoneId,
    policy_ref: policyDigest,
    parents: [promoteV2Digest],
    signed_at: t0 + 430,
    severity: "low",
    code: "AUDIT_INFO",
    message: "Informational alert",
    target_digests: [promoteV2Digest],
  };
  await postArtifact("/artifacts", {
    ...alertUnsigned,
    signatures: [await mustSignEd25519(founder, "founder", alertUnsigned)],
  });

  const approvalUnsigned: ApprovalManifestUnsigned = {
    format: 1,
    kind: "approval",
    bedstone_id: bedstoneId,
    policy_ref: policyDigest,
    parents: [promoteV2Digest],
    signed_at: t0 + 440,
    target_digest: promoteV2Digest,
    decision: "approved",
    scope: "release",
  };
  await postArtifact("/artifacts", {
    ...approvalUnsigned,
    signatures: [await mustSignEd25519(founder, "founder", approvalUnsigned)],
  });

  return {
    baseUrl,
    bedstoneId,
    incDigest,
    policyDigest,
    stageV2Digest,
    promoteV2Digest,
    relCommitDigest,
    openStageDigest,
    readToken,
    fullToken,
    agentToken,
    founder,
    agent,
    t0,
    binaryBytes,
    r2Bytes,
    v2Tree: v2Files.tree,
  };
}

describe("v0.1 Partial-Hydration, HTTP Ergonomics & ETag/304 (@bedstone/cloudflare)", () => {
  it("serves compact GET /refs and GET /state?includeTrees=false while keeping GET /state backwards-compatible", async () => {
    const repo = await setupRichRepo("v01-refs-state");
    const auth = { authorization: `Bearer ${repo.readToken}` };

    const refsRes = await SELF.fetch(`${repo.baseUrl}/refs`, { headers: auth });
    expect(refsRes.status).toBe(200);
    const refsEtag = refsRes.headers.get("etag");
    expect(refsEtag).toMatch(new RegExp(`^"${repo.policyDigest}:[0-9a-f]{64}"$`));
    const refsJson = (await refsRes.json()) as {
      ok: true;
      value: RefsSummaryResponse;
    };
    expect(refsJson.ok).toBe(true);
    expect(refsJson.value.bedstoneId).toBe(repo.bedstoneId);
    expect(refsJson.value.rpId).toBe("bedstone.dev");
    expect(refsJson.value.activePolicyDigest).toBe(repo.policyDigest);
    expect(refsJson.value.refs).toEqual({
      main: repo.promoteV2Digest,
      release: repo.relCommitDigest,
    });
    expect(refsJson.value.artifactCount).toBe(10);
    expect(refsJson.value.filesCountByRef).toEqual({ main: 9, release: 1 });
    expect(refsJson.value.openStagesCount).toBe(1);
    expect(refsJson.value.ticketsCount).toBe(1);
    expect(refsJson.value.notesCount).toBe(1);
    expect(refsJson.value.alertsCount).toBe(1);
    expect(refsJson.value.approvalsCount).toBe(1);
    expect("trees" in (refsJson.value as unknown as Record<string, unknown>)).toBe(false);

    // GET /state?includeTrees=false omits trees while preserving refs/policy/governance
    const slimStateRes = await SELF.fetch(
      `${repo.baseUrl}/state?includeTrees=false`,
      { headers: auth },
    );
    expect(slimStateRes.status).toBe(200);
    const slimJson = (await slimStateRes.json()) as {
      ok: true;
      value: RepoStateWithoutTreesResponse;
    };
    expect(slimJson.ok).toBe(true);
    expect("trees" in (slimJson.value as unknown as Record<string, unknown>)).toBe(false);
    expect(slimJson.value.refs["main"]).toBe(repo.promoteV2Digest);
    expect(Object.keys(slimJson.value.tickets)).toEqual(["REV-101"]);
    expect(slimJson.value.notes).toHaveLength(1);
    expect(Object.keys(slimJson.value.alerts)).toHaveLength(1);
    expect(slimJson.value.approvals).toHaveLength(1);
    expect(slimJson.value.activePolicy.signers["founder"]).toBeTruthy();

    // Default GET /state stays 100% backwards-compatible
    const fullStateRes = await SELF.fetch(`${repo.baseUrl}/state`, {
      headers: auth,
    });
    expect(fullStateRes.status).toBe(200);
    const fullJson = (await fullStateRes.json()) as {
      ok: true;
      value: RepoStateResponse;
    };
    expect(Object.keys(fullJson.value.trees["main"] ?? {})).toHaveLength(9);

    // Invalid includeTrees param -> 400 InvalidManifest
    const badParam = await SELF.fetch(
      `${repo.baseUrl}/state?includeTrees=maybe`,
      { headers: auth },
    );
    expect(badParam.status).toBe(400);
    expect(((await badParam.json()) as { error: { code: string } }).error.code).toBe(
      "InvalidManifest",
    );
  });

  it("supports GET /files prefix filtering, UTF-8/base64 inline batch hydration, R2 skip, pagination & invalid prefix rejection", async () => {
    const repo = await setupRichRepo("v01-files-prefix");
    const auth = { authorization: `Bearer ${repo.readToken}` };

    // 1. Prefix-filtered inline batch hydration (includes UTF-8 text, binary <= 256 KiB, and R2 > 256 KiB)
    const subRes = await SELF.fetch(
      `${repo.baseUrl}/files?ref=main&prefix=${encodeURIComponent("bundled/sub/")}&inline=true`,
      { headers: auth },
    );
    expect(subRes.status).toBe(200);
    const subJson = (await subRes.json()) as { ok: true; value: ListFilesResponse };
    expect(subJson.value.ref).toBe("main");
    expect(subJson.value.prefix).toBe("bundled/sub/");
    expect(subJson.value.entries.map((e) => e.path)).toEqual([
      "bundled/sub/a.md",
      "bundled/sub/b.md",
      "bundled/sub/bin.dat",
      "bundled/sub/d.md",
      "bundled/sub/large.bin",
    ]);
    expect(subJson.value.truncated).toBe(false);
    expect(subJson.value.nextCursor).toBeNull();

    const byPath = new Map(subJson.value.entries.map((e) => [e.path, e]));
    expect(byPath.get("bundled/sub/a.md")?.encoding).toBe("utf8");
    expect(byPath.get("bundled/sub/a.md")?.content).toBe("Sub A\n");
    expect(byPath.get("bundled/sub/b.md")?.content).toBe("Sub B updated\n");

    const binEntry = byPath.get("bundled/sub/bin.dat")!;
    expect(binEntry.inline).toBe(true);
    expect(binEntry.encoding).toBe("base64");
    const decodedBin = Uint8Array.from(atob(binEntry.content!), (c) =>
      c.charCodeAt(0),
    );
    expect(Array.from(decodedBin)).toEqual(Array.from(repo.binaryBytes));

    const r2Entry = byPath.get("bundled/sub/large.bin")!;
    expect(r2Entry.inline).toBe(false);
    expect(r2Entry.storage).toBe("r2");
    expect(r2Entry.content).toBeUndefined();

    // 2. Literal % and _ in prefix must NOT act as SQL LIKE wildcards
    const specialRes = await SELF.fetch(
      `${repo.baseUrl}/files?ref=main&prefix=${encodeURIComponent("special/100%_test/")}&inline=false`,
      { headers: auth },
    );
    expect(specialRes.status).toBe(200);
    const specialJson = (await specialRes.json()) as {
      ok: true;
      value: ListFilesResponse;
    };
    expect(specialJson.value.entries.map((e) => e.path)).toEqual([
      "special/100%_test/x.txt",
    ]);

    // 3. Cursor pagination with limit=2 across bundled/sub/
    const collected: string[] = [];
    let cursor: string | null = null;
    for (let page = 0; page < 5; page++) {
      const qs = new URLSearchParams({
        ref: "main",
        prefix: "bundled/sub/",
        inline: "true",
        limit: "2",
      });
      if (cursor) qs.set("cursor", cursor);
      const pRes = await SELF.fetch(`${repo.baseUrl}/files?${qs.toString()}`, {
        headers: auth,
      });
      expect(pRes.status).toBe(200);
      const pJson = (await pRes.json()) as { ok: true; value: ListFilesResponse };
      collected.push(...pJson.value.entries.map((e) => e.path));
      cursor = pJson.value.nextCursor;
      if (!cursor) break;
    }
    expect(collected).toEqual([
      "bundled/sub/a.md",
      "bundled/sub/b.md",
      "bundled/sub/bin.dat",
      "bundled/sub/d.md",
      "bundled/sub/large.bin",
    ]);

    // 4. Reject malformed prefixes with 400 InvalidManifest
    const badPrefixes = [
      "../secret",
      "bundled/../SPEC.md",
      "/etc/passwd",
      "bundled//sub",
      "bundled\\sub",
      ".",
      "..",
      "./bundled",
      "bundled/\x01bad",
      "__proto__/x",
    ];
    for (const bad of badPrefixes) {
      const r = await SELF.fetch(
        `${repo.baseUrl}/files?ref=main&prefix=${encodeURIComponent(bad)}`,
        { headers: auth },
      );
      expect(r.status).toBe(400);
      expect(((await r.json()) as { error: { code: string } }).error.code).toBe(
        "InvalidManifest",
      );
    }

    // 5. Invalid limit / cursor / unknown ref (drain response bodies cleanly for isolated storage)
    const badLimit = await SELF.fetch(`${repo.baseUrl}/files?limit=0`, { headers: auth });
    expect(badLimit.status).toBe(400);
    await badLimit.text();

    const badCursor = await SELF.fetch(`${repo.baseUrl}/files?cursor=../bad`, { headers: auth });
    expect(badCursor.status).toBe(400);
    await badCursor.text();

    const missingRef = await SELF.fetch(`${repo.baseUrl}/files?ref=nonexistent`, { headers: auth });
    expect(missingRef.status).toBe(404);
    await missingRef.text();
  });

  it("enforces the 4 MiB inline payload response cap with clean nextCursor pagination", async () => {
    const repoKey = "v01-files-4mib-cap";
    const t0 = Date.now() - 5_000;
    const founder = await generateEd25519KeyPair();

    // Create 72 inline files of 64,000 bytes each (~4.6 MiB total > 4 MiB cap)
    const fileMap: Record<string, string> = {};
    for (let i = 0; i < 72; i++) {
      const label = String(i).padStart(3, "0");
      fileMap[`pack/f-${label}.txt`] = `[${label}]`.repeat(12_800);
    }
    const built = await makeTreeWithBlobs(fileMap);
    const incUnsigned: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: built.tree,
      tree_digest: built.treeDigest,
    };
    const incArtifact = {
      ...incUnsigned,
      signatures: [await mustSignEd25519(founder, "founder", incUnsigned)],
    };
    const incDigestRes = await digestManifest(
      incArtifact as unknown as Record<string, unknown>,
    );
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const bedstoneId = formatBedstoneId(incDigestRes.value);
    const token = await mintTestToken(bedstoneId, ["read", "promote"], {
      keyId: "founder",
      ttlMs: 300_000,
    });
    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoKey));
    const incRes = await stub.inception({
      artifact: incArtifact,
      blobs: built.blobs,
      token,
    });
    expect(incRes.ok).toBe(true);

    const p1Res = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/files?ref=main&prefix=pack/&inline=true`,
      { headers: { authorization: `Bearer ${token}` } },
    );
    expect(p1Res.status).toBe(200);
    const p1 = (await p1Res.json()) as { ok: true; value: ListFilesResponse };
    expect(p1.value.truncated).toBe(true);
    expect(p1.value.nextCursor).toBeTruthy();
    expect(p1.value.inlineBytes).toBeLessThanOrEqual(4 * 1024 * 1024);
    expect(p1.value.count).toBeLessThan(72);

    const p2Res = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/files?ref=main&prefix=pack/&inline=true&cursor=${encodeURIComponent(p1.value.nextCursor!)}`,
      { headers: { authorization: `Bearer ${token}` } },
    );
    expect(p2Res.status).toBe(200);
    const p2 = (await p2Res.json()) as { ok: true; value: ListFilesResponse };
    expect(p2.value.truncated).toBe(false);
    expect(p2.value.nextCursor).toBeNull();
    expect(p1.value.count + p2.value.count).toBe(72);
  });

  it("supports server-side GET /history and GET /diff across refs, committed artifacts, stages, and prefixes", async () => {
    const repo = await setupRichRepo("v01-history-diff");
    const auth = { authorization: `Bearer ${repo.readToken}` };

    // 1. Reverse-chronological history (default)
    const histRes = await SELF.fetch(`${repo.baseUrl}/history?limit=4`, {
      headers: auth,
    });
    expect(histRes.status).toBe(200);
    const histJson = (await histRes.json()) as {
      ok: true;
      value: HistoryResponse;
    };
    expect(histJson.value.totalArtifacts).toBe(10);
    expect(histJson.value.count).toBe(4);
    expect(histJson.value.entries.map((e) => e.kind)).toEqual([
      "approval",
      "alert",
      "note",
      "ticket_delta",
    ]);
    expect(histJson.value.entries[0]!.policyRef).toBe(repo.policyDigest);
    expect(histJson.value.nextCursor).toBe(histJson.value.entries[3]!.seq);

    // 2. Kind filter + ref filter
    const filteredRes = await SELF.fetch(
      `${repo.baseUrl}/history?ref=main&kind=promote,policy`,
      { headers: auth },
    );
    expect(filteredRes.status).toBe(200);
    const filteredJson = (await filteredRes.json()) as {
      ok: true;
      value: HistoryResponse;
    };
    expect(filteredJson.value.entries.map((e) => e.kind)).toEqual([
      "promote",
      "policy",
    ]);
    expect(filteredJson.value.entries[0]!.message).toBe("Promote v2 to main");
    expect(filteredJson.value.entries[1]!.message).toBe("Confirm v0.1 policy");

    // 3. Invalid history query params -> 400
    const badHist = await SELF.fetch(`${repo.baseUrl}/history?kind=bogus`, { headers: auth });
    expect(badHist.status).toBe(400);
    await badHist.text();

    // 4. GET /diff: inception artifact -> main ref
    const diffIncMain = await SELF.fetch(
      `${repo.baseUrl}/diff?from=${repo.incDigest}&to=main`,
      { headers: auth },
    );
    expect(diffIncMain.status).toBe(200);
    const d1 = (await diffIncMain.json()) as { ok: true; value: DiffResponse };
    expect(d1.value.from).toEqual({
      label: repo.incDigest,
      kind: "artifact",
      digest: repo.incDigest,
    });
    expect(d1.value.to).toEqual({
      label: "main",
      kind: "ref",
      digest: repo.promoteV2Digest,
    });
    expect(d1.value.diff.added.map((e) => e.path)).toEqual(["bundled/sub/d.md"]);
    expect(d1.value.diff.removed.map((e) => e.path)).toEqual([
      "bundled/other/c.md",
    ]);
    expect(d1.value.diff.modified.map((e) => e.path)).toEqual([
      "SPEC.md",
      "bundled/sub/b.md",
      "seedspec.yaml",
    ]);

    // 5. GET /diff: policy artifact (walks parent tree) -> short hex prefix of open stage
    const diffPolicyStage = await SELF.fetch(
      `${repo.baseUrl}/diff?from=${repo.policyDigest}&to=${repo.openStageDigest.slice(0, 12)}`,
      { headers: auth },
    );
    expect(diffPolicyStage.status).toBe(200);
    const d2 = (await diffPolicyStage.json()) as { ok: true; value: DiffResponse };
    expect(d2.value.to.kind).toBe("stage");
    expect(d2.value.to.digest).toBe(repo.openStageDigest);
    expect(d2.value.diff.stats.modified).toBe(2);
    expect(d2.value.diff.stats.removed).toBe(7);

    // 6. GET /diff: ref vs ref (main -> release)
    const diffRefs = await SELF.fetch(
      `${repo.baseUrl}/diff?from=main&to=release`,
      { headers: auth },
    );
    expect(diffRefs.status).toBe(200);
    const d3 = (await diffRefs.json()) as { ok: true; value: DiffResponse };
    expect(d3.value.from.kind).toBe("ref");
    expect(d3.value.to.kind).toBe("ref");
    expect(d3.value.diff.stats.modified).toBe(1);
    expect(d3.value.diff.stats.removed).toBe(8);

    // 7. Missing params -> 400, unknown target -> 404
    const missingTo = await SELF.fetch(`${repo.baseUrl}/diff?from=main`, { headers: auth });
    expect(missingTo.status).toBe(400);
    await missingTo.text();

    const unknownTarget = await SELF.fetch(`${repo.baseUrl}/diff?from=main&to=nonexistent`, {
      headers: auth,
    });
    expect(unknownTarget.status).toBe(404);
    await unknownTarget.text();
  });

  it("emits strong ETags and returns 304 Not Modified on /blobs/:sha256, /files/:path, /refs, and /bundle", async () => {
    const repo = await setupRichRepo("v01-etag-304");
    const auth = { authorization: `Bearer ${repo.readToken}` };

    // 1. GET /blobs/:sha256
    const specSha = repo.v2Tree["SPEC.md"]!.sha256;
    const blobRes = await SELF.fetch(`${repo.baseUrl}/blobs/${specSha}`, {
      headers: auth,
    });
    expect(blobRes.status).toBe(200);
    const blobEtag = blobRes.headers.get("etag");
    expect(blobEtag).toBe(`"${specSha}"`);
    expect(blobRes.headers.get("cache-control")).toContain("immutable");
    await blobRes.arrayBuffer();

    const blob304 = await SELF.fetch(`${repo.baseUrl}/blobs/${specSha}`, {
      headers: { ...auth, "if-none-match": blobEtag! },
    });
    expect(blob304.status).toBe(304);
    expect((await blob304.arrayBuffer()).byteLength).toBe(0);

    // Comma list & weak comparison on If-None-Match
    const blob304List = await SELF.fetch(`${repo.baseUrl}/blobs/${specSha}`, {
      headers: { ...auth, "if-none-match": `"0000", W/${blobEtag!}` },
    });
    expect(blob304List.status).toBe(304);
    await blob304List.arrayBuffer();

    // Non-matching If-None-Match -> 200
    const blob200Miss = await SELF.fetch(`${repo.baseUrl}/blobs/${specSha}`, {
      headers: { ...auth, "if-none-match": '"deadbeef"' },
    });
    expect(blob200Miss.status).toBe(200);
    await blob200Miss.arrayBuffer();

    // 2. GET /files/:path (inline + R2)
    const fileUrl = `${repo.baseUrl}/files/${encodeURIComponent("bundled/sub/large.bin")}?ref=main`;
    const r2FileRes = await SELF.fetch(fileUrl, { headers: auth });
    expect(r2FileRes.status).toBe(200);
    const r2Sha = repo.v2Tree["bundled/sub/large.bin"]!.sha256;
    expect(r2FileRes.headers.get("etag")).toBe(`"${r2Sha}"`);
    await r2FileRes.arrayBuffer();

    const r2File304 = await SELF.fetch(fileUrl, {
      headers: { ...auth, "if-none-match": `"${r2Sha}"` },
    });
    expect(r2File304.status).toBe(304);
    expect((await r2File304.arrayBuffer()).byteLength).toBe(0);

    // 3. GET /refs + ETag invalidation after appending a note
    const refsRes1 = await SELF.fetch(`${repo.baseUrl}/refs`, { headers: auth });
    expect(refsRes1.status).toBe(200);
    const refsEtag1 = refsRes1.headers.get("etag")!;
    await refsRes1.text();
    const refs304 = await SELF.fetch(`${repo.baseUrl}/refs`, {
      headers: { ...auth, "if-none-match": refsEtag1 },
    });
    expect(refs304.status).toBe(304);
    expect((await refs304.arrayBuffer()).byteLength).toBe(0);

    const extraNoteUnsigned: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.policyDigest,
      parents: [repo.promoteV2Digest],
      signed_at: repo.t0 + 500,
      body: "Invalidate /refs ETag",
    };
    const notePost = await SELF.fetch(`${repo.baseUrl}/artifacts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${repo.agentToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        artifact: {
          ...extraNoteUnsigned,
          signatures: [
            await mustSignEd25519(repo.agent, "agent", extraNoteUnsigned),
          ],
        },
      }),
    });
    expect(notePost.status).toBe(201);
    await notePost.text();

    const refsRes2 = await SELF.fetch(`${repo.baseUrl}/refs`, {
      headers: { ...auth, "if-none-match": refsEtag1 },
    });
    expect(refsRes2.status).toBe(200);
    const refsEtag2 = refsRes2.headers.get("etag")!;
    await refsRes2.text();
    expect(refsEtag2).not.toBe(refsEtag1);

    // 4. GET /bundle
    const bundleRes1 = await SELF.fetch(`${repo.baseUrl}/bundle`, {
      headers: auth,
    });
    expect(bundleRes1.status).toBe(200);
    const bundleSha = bundleRes1.headers.get("x-bedstone-bundle-sha256")!;
    const bundleEtag = bundleRes1.headers.get("etag")!;
    expect(bundleEtag).toBe(`"${bundleSha}"`);
    const bundleText = await bundleRes1.text();
    expect(await sha256Hex(utf8Encode(bundleText))).toBe(bundleSha);

    const bundle304 = await SELF.fetch(`${repo.baseUrl}/bundle`, {
      headers: { ...auth, "if-none-match": bundleEtag },
    });
    expect(bundle304.status).toBe(304);
    expect((await bundle304.arrayBuffer()).byteLength).toBe(0);
  });

  it("enforces read capability-token scope, DO clock expiry, bedstoneId binding, and uninitialized-DO guards on every new route", async () => {
    const repo = await setupRichRepo("v01-auth-guards");
    const specSha = repo.v2Tree["SPEC.md"]!.sha256;

    const expiredReadToken = await mintTestToken(repo.bedstoneId, ["read"], {
      keyId: "expired",
      ttlMs: 1_000,
      nowMs: Date.now() - 60_000,
    });
    const wrongRepoToken = await mintTestToken(
      `bedstone:${"f".repeat(64)}`,
      ["read"],
      { keyId: "other-repo", ttlMs: 300_000 },
    );

    const routes = [
      "/refs",
      "/state?includeTrees=false",
      "/files?ref=main&prefix=bundled/&inline=true",
      "/history?limit=5",
      `/diff?from=${repo.incDigest}&to=main`,
      `/files/SPEC.md?ref=main`,
      `/blobs/${specSha}`,
      "/bundle",
    ];

    for (const route of routes) {
      // Missing token -> 403 InsufficientRole (even with If-None-Match: *)
      const noTok = await SELF.fetch(`${repo.baseUrl}${route}`, {
        headers: { "if-none-match": "*" },
      });
      expect(noTok.status).toBe(403);
      expect(((await noTok.json()) as { error: { code: string } }).error.code).toBe(
        "InsufficientRole",
      );

      // Token lacking read scope -> 403 InsufficientRole
      const noRead = await SELF.fetch(`${repo.baseUrl}${route}`, {
        headers: {
          authorization: `Bearer ${repo.agentToken}`,
          "if-none-match": "*",
        },
      });
      expect(noRead.status).toBe(403);
      expect(((await noRead.json()) as { error: { code: string } }).error.code).toBe(
        "InsufficientRole",
      );

      // Expired read token (DO clock!) -> 401 KeyExpired
      const exp = await SELF.fetch(`${repo.baseUrl}${route}`, {
        headers: {
          authorization: `Bearer ${expiredReadToken}`,
          "if-none-match": "*",
        },
      });
      expect(exp.status).toBe(401);
      expect(((await exp.json()) as { error: { code: string } }).error.code).toBe(
        "KeyExpired",
      );

      // Cross-repo read token -> 403 BindingMismatch
      const wrongRepo = await SELF.fetch(`${repo.baseUrl}${route}`, {
        headers: {
          authorization: `Bearer ${wrongRepoToken}`,
          "if-none-match": "*",
        },
      });
      expect(wrongRepo.status).toBe(403);
      expect(
        ((await wrongRepo.json()) as { error: { code: string } }).error.code,
      ).toBe("BindingMismatch");
    }

    // Uninitialized DO with valid read token MUST fail closed (400 InvalidManifest, never 304)
    const uninitUrl = "https://bedstone.test/repos/v01-uninitialized-guard";
    const anyValidReadToken = await mintTestToken(
      `bedstone:${"a".repeat(64)}`,
      ["read"],
      { keyId: "probe", ttlMs: 300_000 },
    );
    const uninit400Routes = [
      "/refs",
      "/state?includeTrees=false",
      "/files?ref=main",
      "/history",
      "/diff?from=main&to=main",
      "/bundle",
    ];
    for (const route of uninit400Routes) {
      const r = await SELF.fetch(`${uninitUrl}${route}`, {
        headers: {
          authorization: `Bearer ${anyValidReadToken}`,
          "if-none-match": "*",
        },
      });
      expect(r.status).toBe(400);
      expect(((await r.json()) as { error: { code: string } }).error.code).toBe(
        "InvalidManifest",
      );
    }
  });
});
