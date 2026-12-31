import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  computeTreeDigest,
  decodeBundle,
  digestManifest,
  evaluateStageGates,
  explainArtifact,
  formatBedstoneId,
  generateEd25519KeyPair,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  verifyArtifact,
  verifyRepository,
  type ExplainChange,
  type Policy,
  type SignedArtifact,
} from "../src/index.js";
import { inspectJson } from "../src/json-inspect.js";

type KeyPair = Awaited<ReturnType<typeof generateEd25519KeyPair>>;
type Files = Record<string, string | { readonly text: string; readonly mode: string }>;

const T0 = 1798646600000;
const REPO_ROOT = resolve(process.cwd());
const REGRESSIONS = resolve(REPO_ROOT, "reference/rust-verifier/tests/regressions");
const CONFORMANCE = resolve(REPO_ROOT, "conformance/v0.2");

async function makeTree(files: Files) {
  const blobs = new Map<string, Uint8Array>();
  const tree: Record<string, { sha256: string; size: number; mode: string }> = {};
  for (const [path, file] of Object.entries(files)) {
    const { text, mode } = typeof file === "string" ? { text: file, mode: "100644" } : file;
    const bytes = utf8Encode(text);
    const sha256 = await sha256Hex(bytes);
    blobs.set(sha256, bytes);
    tree[path] = { sha256, size: bytes.byteLength, mode };
  }
  const digest = await computeTreeDigest(tree);
  if (!digest.ok) throw new Error(digest.error.message);
  return { tree, treeDigest: digest.value, blobs };
}

async function sign(key: KeyPair, signerId: string, unsigned: Record<string, unknown>) {
  const signature = await signArtifactEd25519(key.privateKey, signerId, unsigned as never);
  if (!signature.ok) throw new Error(signature.error.message);
  const signed = { ...unsigned, signatures: [signature.value] } as unknown as SignedArtifact;
  const digest = await digestManifest(signed as unknown as Record<string, unknown>);
  if (!digest.ok) throw new Error(digest.error.message);
  return { signed, digest: digest.value };
}

async function decodeAndVerify(path: string) {
  const decoded = await decodeBundle(readFileSync(path, "utf8"));
  if (!decoded.ok) return decoded;
  const verified = await verifyRepository(
    {
      artifacts: decoded.value.records.map((r) => ({
        rawJson: r.rawJson,
        expectedDigest: r.digest,
      })),
    },
    { verifyBlobs: true, ports: { blobs: decoded.value.blobStore } },
  );
  if (!verified.ok) return verified;
  return { ok: true as const, state: verified.value, blobs: decoded.value.blobStore };
}

/** A repository with one stage that turns `before` into `after`. */
async function stagedChange(before: Files, after: Files, targetRef = "main") {
  const founder = await generateEd25519KeyPair();
  const agent = await generateEd25519KeyPair();
  const policy: Policy = {
    signers: {
      founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
      agent: { id: "agent", algorithm: "ed25519", public_key: agent.publicKeyBase64Url, roles: ["stage"] },
    },
    promotionQuorum: { k: 1 },
  };
  const from = await makeTree(before);
  const to = await makeTree(after);
  const inception = await sign(founder, "founder", {
    format: 1, kind: "inception", signed_at: T0, rp_id: "example.com", allowed_origins: ["https://example.com"],
    policy, initial_tree: from.tree, tree_digest: from.treeDigest,
  });
  const common = { format: 1, bedstone_id: formatBedstoneId(inception.digest), policy_ref: inception.digest, parents: [inception.digest] };
  const stage = await sign(agent, "agent", {
    ...common, kind: "stage", stage_id: "s", base_commit: inception.digest, signed_at: T0 + 1000,
    tree: to.tree, tree_digest: to.treeDigest, summary: "s", target_ref: targetRef,
  });
  const promote = await sign(founder, "founder", {
    ...common, kind: "promote", ref: targetRef, signed_at: T0 + 2000, stage_digest: stage.digest, tree_digest: to.treeDigest,
  });
  const verified = await verifyRepository({ artifacts: [inception.signed, stage.signed] });
  if (!verified.ok) throw new Error(verified.error.message);
  const explained = await explainArtifact({
    state: verified.value, subject: stage.digest, asOfMs: T0 + 2000, source: "local",
    blobs: new Map([...from.blobs, ...to.blobs]),
  });
  if (!explained.ok) throw new Error(explained.error.message);
  return { state: verified.value, stage, promote, explain: explained.value };
}

async function changesFor(before: string, after: string): Promise<readonly ExplainChange[]> {
  const { explain } = await stagedChange({ "a.json": before }, { "a.json": after });
  expect(explain.truncated).toBe(false);
  return explain.changes;
}

describe("explain regression vectors shared with the Rust verifier", () => {
  const suite = JSON.parse(readFileSync(resolve(REGRESSIONS, "vectors.json"), "utf8")) as {
    vectors: Array<{
      id: string;
      fixture: string;
      category: string;
      input: { subject: string; asOfMs: number; metadataOnly?: boolean };
      expected: { ok: boolean; errorCode?: string; explain?: unknown };
    }>;
  };

  it.each(suite.vectors.map((v) => [v.id, v] as const))("%s", async (_id, vector) => {
    const loaded = await decodeAndVerify(resolve(REGRESSIONS, vector.fixture));
    if (vector.category === "verify") {
      expect(loaded.ok ? undefined : loaded.error.code).toBe(vector.expected.errorCode);
      return;
    }
    if (!loaded.ok) throw new Error(loaded.error.message);
    const explained = await explainArtifact({
      state: loaded.state,
      subject: vector.input.subject,
      asOfMs: vector.input.asOfMs,
      source: "bundle",
      blobs: loaded.blobs,
      metadataOnly: vector.input.metadataOnly === true,
    });
    if (!vector.expected.ok) {
      expect(explained.ok ? undefined : explained.error.code).toBe(vector.expected.errorCode);
      return;
    }
    if (!explained.ok) throw new Error(explained.error.message);
    expect(JSON.parse(JSON.stringify(explained.value))).toEqual(vector.expected.explain);
  });
});

describe("explain file modes", () => {
  it("reports a mode-only change by its modes, without a patch that looks empty", async () => {
    const { explain } = await stagedChange(
      { "deploy/target": "../../etc/shadow", "run.sh": "echo hi\n" },
      {
        "deploy/target": { text: "../../etc/shadow", mode: "120000" },
        "run.sh": { text: "echo bye\n", mode: "100755" },
        "new.sh": { text: "echo new\n", mode: "100755" },
        "plain.txt": "plain\n",
      },
    );
    const byPath = Object.fromEntries(explain.changes.map((c) => [c.path, c]));
    const target = byPath["deploy/target"]!;
    expect(target).toEqual({
      path: "deploy/target",
      beforeSha256: target.afterSha256,
      afterSha256: target.afterSha256,
      beforeMode: "100644",
      afterMode: "120000",
    });
    expect(byPath["run.sh"]).toMatchObject({ beforeMode: "100644", afterMode: "100755" });
    expect(byPath["run.sh"]!.patch).toContain("+echo bye");
    expect(byPath["new.sh"]).toMatchObject({ afterMode: "100755" });
    expect(byPath["new.sh"]).not.toHaveProperty("beforeMode");
    expect(byPath["plain.txt"]).not.toHaveProperty("afterMode");
  });
});

describe("explain JSON fidelity", () => {
  it.each([
    ["a repeated key", '{"admin":false,"limit":200}', '{"admin":true,"limit":500,"admin":false}', '"admin":true'],
    ["an integer above 2^53 - 1", '{"max":9007199254740992,"n":1}', '{"max":9007199254740993,"n":2}', "9007199254740993"],
    ["a number that overflows a double", '{"max":1,"n":1}', '{"max":1e999,"n":2}', "1e999"],
    ["a number that underflows a double", '{"min":0,"n":1}', '{"min":1e-999,"n":2}', "1e-999"],
    ["a decimal a double cannot hold", '{"rate":0.1,"n":1}', '{"rate":0.1000000000000000055,"n":2}', "0.1000000000000000055"],
    ["an unpaired surrogate", '{"name":"a"}', '{"name":"\\ud800"}', "\\ud800"],
  ])("shows %s as text instead of a value that hides it", async (_label, before, after, visible) => {
    const changes = await changesFor(before, after);
    expect(changes).toHaveLength(1);
    expect(changes[0]).not.toHaveProperty("pointer");
    expect(changes[0]!.patch).toContain(visible);
    expect(JSON.stringify(changes)).not.toContain("null");
    expect(JSON.stringify(changes).replaceAll("\\\\", "")).not.toMatch(/\\ud[89a-f]/i);
  });

  it("keeps JSON Pointer diffs for JSON that parsing preserves", async () => {
    const changes = await changesFor(
      '{"max":9007199254740991,"rate":1.0,"s":"\\ud83d\\ude00"}',
      '{"max":-9007199254740991,"rate":1,"s":"\\ud83d\\ude01"}',
    );
    expect(changes.map((c) => c.pointer)).toEqual(["/max", "/s"]);
  });

  it("classifies depth and losslessness from the source text", () => {
    for (const text of ["-0", "0e99999999999999999999", "1.50e2", "5e-324", '[{"a":1},{"a":2}]', '{"a":{"a":"a"}}']) {
      expect(inspectJson(text).lossless, text).toBe(true);
    }
    for (const text of ["1e300", "-1e999", "9007199254740991.4", "1e-99999999999999999999", '{"a":1,"\\u0061":2}', '"\\ude00\\ud83d"', '{"\\ud800":1}']) {
      expect(inspectJson(text).lossless, text).toBe(false);
    }
    for (const [text, depth] of [["1", 0], ["[]", 0], ["[1]", 1], ['{"a":[{}]}', 2]] as const) {
      expect(inspectJson(text).depth, text).toBe(depth);
    }
    expect(inspectJson(`1${"0".repeat(60_000)}1`).lossless).toBe(false);
  });
});

describe("explain agrees with promotion on refs that do not exist yet", () => {
  it("reports ready_to_promote, matches the gate evaluation, and the promotion is accepted", async () => {
    const { state, stage, promote, explain } = await stagedChange({ "a.txt": "v0\n" }, { "a.txt": "v1\n" }, "release");
    expect(explain.status).toBe("ready_to_promote");
    expect(explain.nextActions).toEqual([{ kind: "promote", stageDigest: stage.digest }]);
    expect(explain.basis.head).toBeUndefined();
    const gates = evaluateStageGates(state, stage.digest, "release", T0 + 2000);
    expect(gates.ok && gates.value.ready).toBe(true);
    const promoted = await verifyArtifact({ artifact: promote.signed, state });
    expect(promoted.ok).toBe(true);
  });
});

describe("emergency revocation cannot lock out an approval gate", () => {
  it("the conformance fixture is a valid policy that only the emergency rule refuses", async () => {
    const path = resolve(CONFORMANCE, "fixtures/neg-emergency-revocation-gate-lockout.ndjson");
    expect((await decodeBundle(readFileSync(path, "utf8"))).ok).toBe(true);
    const loaded = await decodeAndVerify(path);
    expect(loaded.ok ? undefined : loaded.error.code).toBe("InsufficientRole");
  });

  it("accepts the same revocation when the gate stays intact and satisfiable", async () => {
    const keys: Record<string, KeyPair> = {};
    for (const id of ["founder", "steward", "finance", "finance2"]) keys[id] = await generateEd25519KeyPair();
    const signer = (id: string, roles: readonly string[], extra = {}) => ({
      id, algorithm: "ed25519", public_key: keys[id]!.publicKeyBase64Url, roles, ...extra,
    });
    const scopes = { approvalScopes: ["finance"] };
    const signers = {
      founder: signer("founder", ["promoter"]),
      steward: signer("steward", ["steward"]),
      finance: signer("finance", ["approver"], scopes),
      finance2: signer("finance2", ["approver"], scopes),
    };
    const base = { signers, promotionQuorum: { k: 1 }, emergencyRevocation: { k: 1, roles: ["steward"] } };
    const gated = { ...base, approvalGates: [{ scope: "finance", k: 1 }] };
    const inception = await sign(keys["founder"]!, "founder", {
      format: 1, kind: "inception", signed_at: T0, rp_id: "example.com", allowed_origins: ["https://example.com"], policy: gated,
    });
    const revoke = (policy: typeof base) =>
      sign(keys["steward"]!, "steward", {
        format: 1, kind: "policy", bedstone_id: formatBedstoneId(inception.digest), ref: "policy",
        parents: [inception.digest], policy_ref: inception.digest, signed_at: T0 + 1000,
        policy: { ...policy, signers: { ...signers, finance: { ...signers.finance, revoked: true, revokedAt: T0 + 1000 } } },
      });
    const verify = async (artifact: SignedArtifact) => verifyRepository({ artifacts: [inception.signed, artifact] });

    expect((await verify((await revoke(gated)).signed)).ok).toBe(true);
    const dropped = await verify((await revoke(base)).signed);
    expect(dropped.ok ? undefined : dropped.error.code).toBe("InsufficientRole");
  });
});
