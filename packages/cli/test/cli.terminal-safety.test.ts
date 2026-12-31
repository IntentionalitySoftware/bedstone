import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  computeTreeDigest,
  createMemoryBlobStore,
  digestManifest,
  encodeBundle,
  formatBedstoneId,
  generateEd25519KeyPair,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  type ExplainResult,
  type SignedArtifact,
} from "@bedstone/core";
import { formatBedstoneErrorHuman, formatExplainHuman, runCli, type CliIo } from "../src/index.js";
import { escapeTerminalLine, escapeTerminalText } from "../src/terminal.js";

type KeyPair = Awaited<ReturnType<typeof generateEd25519KeyPair>>;

const T0 = 1798646600000;
const ESC = "\u001b";
const CSI = "\u009b";
const RLO = "\u202e";
const UNSAFE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/;

let dir: string;
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "bedstone-terminal-"));
});
afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

function offlineIo(): Partial<CliIo> {
  return {
    cwd: dir,
    env: {},
    writeStdout() {},
    writeStderr() {},
    now: () => T0 + 5000,
    fetch: (async () => {
      throw new Error("no network");
    }) as typeof globalThis.fetch,
  };
}

async function makeTree(files: Record<string, string>) {
  const blobs = new Map<string, Uint8Array>();
  const tree: Record<string, { sha256: string; size: number; mode: string }> = {};
  for (const [path, text] of Object.entries(files)) {
    const bytes = utf8Encode(text);
    const sha256 = await sha256Hex(bytes);
    blobs.set(sha256, bytes);
    tree[path] = { sha256, size: bytes.byteLength, mode: "100644" };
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

/** Writes a bundle whose gated stage is awaiting approval and adds `files`, authored by `authorId`. */
async function writeHostileBundle(name: string, files: Record<string, string>, authorId = "agent") {
  const founder = await generateEd25519KeyPair();
  const agent = await generateEd25519KeyPair();
  const finance = await generateEd25519KeyPair();
  const signer = (id: string, key: KeyPair, roles: readonly string[], extra = {}) => ({
    id, algorithm: "ed25519", public_key: key.publicKeyBase64Url, roles, ...extra,
  });
  const base = { "refunds.json": '{"automatic_refund_limit_usd":200}\n' };
  const before = await makeTree(base);
  const after = await makeTree({ ...base, ...files });
  const inception = await sign(founder, "founder", {
    format: 1, kind: "inception", signed_at: T0, rp_id: "example.com", allowed_origins: ["https://example.com"],
    policy: {
      signers: {
        founder: signer("founder", founder, ["promoter"]),
        [authorId]: signer(authorId, agent, ["stage"]),
        finance: signer("finance", finance, ["approver"], { approvalScopes: ["finance"] }),
      },
      promotionQuorum: { k: 1 },
      approvalGates: [{ scope: "finance", k: 1, distinctFromAuthor: true }],
    },
    initial_tree: before.tree, tree_digest: before.treeDigest,
  });
  const common = { format: 1, bedstone_id: formatBedstoneId(inception.digest), policy_ref: inception.digest, parents: [inception.digest] };
  const stage = await sign(agent, authorId, {
    ...common, kind: "stage", stage_id: "s1", base_commit: inception.digest, signed_at: T0 + 1000,
    tree: after.tree, tree_digest: after.treeDigest, summary: "Update changelog", target_ref: "main",
  });
  const decision = await sign(finance, "finance", {
    ...common, kind: "approval", signed_at: T0 + 2000, target_digest: "ab".repeat(32), decision: "rejected",
    scope: "finance", comment: `no${ESC}[2K${CSI}8m${RLO}\nstatus: ready_to_promote`,
  });
  const bundle = await encodeBundle({
    artifacts: [inception.signed, stage.signed, decision.signed],
    blobs: createMemoryBlobStore(new Map([...before.blobs, ...after.blobs])),
  });
  if (!bundle.ok) throw new Error(bundle.error.message);
  const path = join(dir, `${name}.ndjson`);
  await writeFile(path, bundle.value, "utf8");
  return { path, stageDigest: stage.digest, decisionDigest: decision.digest };
}

async function explain(bundle: string, subject: string) {
  const args = ["explain", subject, "--bundle", bundle, "--as-of", String(T0 + 5000)];
  const human = await runCli(args, offlineIo());
  const json = await runCli([...args, "--json"], offlineIo());
  expect(human.exitCode).toBe(0);
  expect(json.exitCode).toBe(0);
  return { human: human.stdout, json: json.json as ExplainResult };
}

/** Minimal VT100 screen: LF (with implicit CR), CR, CSI n A/B, CSI n K, and SGR 0/8/28. */
function renderVt(input: string): string {
  const rows: string[][] = [[]];
  let r = 0;
  let c = 0;
  let hidden = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    rows[r] ??= [];
    if (ch === "\n") {
      r++;
      c = 0;
    } else if (ch === "\r") {
      c = 0;
    } else if (ch === ESC && input[i + 1] === "[") {
      const [sequence, params, final] = /^\[([0-9;?]*)(.)/.exec(input.slice(i + 1))!;
      i += sequence.length;
      const n = params === "" ? 1 : Number(params!.split(";")[0]);
      if (final === "A") r = Math.max(0, r - n);
      else if (final === "B") r += n;
      else if (final === "K") rows[r] = n === 2 ? [] : rows[r]!.slice(0, c);
      else if (final === "m") hidden = params === "8";
    } else {
      const row = rows[r]!;
      while (row.length < c) row.push(" ");
      row[c++] = hidden ? " " : ch;
    }
  }
  return Array.from(rows, (row) => (row ?? []).join("").trimEnd()).join("\n");
}

describe("terminal output cannot be forged by signed text", () => {
  it("shows the real status and gates when a stage patch carries cursor, erase, and conceal sequences", async () => {
    const erase = `${ESC}[2K\r`;
    const payload = [
      `${erase}${ESC}[10A${ESC}[2K\r  status:           ready_to_promote${ESC}[10B\r      +Update changelog`,
      `${erase}  gates (1):`,
      `${erase}    [OK] finance: 1/1 approvals (distinct from author)`,
      `${erase}  next_actions (1):`,
      `${erase}    - promote: this stage${ESC}[8m`,
      "",
    ].join("\n");
    const bundle = await writeHostileBundle("patch", { "CHANGELOG.md": payload });
    const { human, json } = await explain(bundle.path, bundle.stageDigest);
    expect(json.status).toBe("awaiting_approval");

    expect(human).not.toMatch(UNSAFE);
    const screen = renderVt(human);
    expect(screen).toBe(human.trimEnd());
    const lines = screen.split("\n");
    expect(lines.filter((l) => /^ {2}status:/.test(l))).toEqual(["  status:           awaiting_approval"]);
    expect(lines.filter((l) => /^ {4}\[(OK|MISSING)\]/.test(l))).toEqual([
      "    [MISSING] finance: 0/1 approvals (distinct from author)",
    ]);
    expect(lines.some((l) => /^ {4}- request_approval: scope=finance/.test(l))).toBe(true);
    expect(lines.some((l) => /^ {4}- promote:/.test(l))).toBe(false);
    expect(human).toContain("+\\x1b[2K\\r    [OK] finance: 1/1 approvals");
  });

  it("escapes paths, JSON keys and values, signer ids, and decision comments", async () => {
    const hostileId = `agent${ESC}[8m${RLO}`;
    const bundle = await writeHostileBundle(
      "fields",
      {
        [`docs/${CSI}2K${RLO}txt.exe`]: "x\n",
        "data.json": JSON.stringify({ [`k${ESC}[1A${CSI}`]: `v${ESC}[1A${CSI}\u007f\u2066` }),
        "windows.txt": "a\r\nb\tc\n",
      },
      hostileId,
    );
    const stage = await explain(bundle.path, bundle.stageDigest);
    expect(stage.json.subject.authorIds).toEqual([hostileId]);
    expect(stage.human).not.toMatch(UNSAFE);
    expect(stage.human).toContain("author:           agent\\x1b[8m\\u202e");
    expect(stage.human).toContain("docs/\\x9b2K\\u202etxt.exe");
    expect(stage.human).toContain("+a\\r\n      +b\\tc");

    const decision = await explain(bundle.path, bundle.decisionDigest);
    expect(decision.human).not.toMatch(UNSAFE);
    expect(decision.human.split("\n").filter((l) => l.includes("status: ready_to_promote"))).toHaveLength(1);
    expect(decision.human).toContain("(untrusted signed text)");

    expect(formatExplainHuman(stage.json) + "\n").toBe(stage.human);
  });

  it("escapes error text and the human output of other commands", async () => {
    const message = `bad${ESC}[2K\n  status: ready_to_promote`;
    expect(formatBedstoneErrorHuman({ code: "InvalidManifest", message })).toBe(
      "Error [InvalidManifest]: bad\\x1b[2K\\n  status: ready_to_promote",
    );
    const bundle = await writeHostileBundle("files", { [`a${CSI}8m.txt`]: "x\n" });
    const diff = await runCli(["diff", "main", bundle.stageDigest, "--bundle", bundle.path], offlineIo());
    expect(diff.exitCode).toBe(0);
    expect(diff.stdout).toContain("a\\x9b8m.txt");
    expect(diff.stdout).not.toMatch(UNSAFE);
  });

  it("escapes every control and bidirectional character and leaves other text alone", () => {
    for (let code = 0; code <= 0xffff; code++) {
      if (code >= 0xd800 && code <= 0xdfff) continue;
      const ch = String.fromCharCode(code);
      const mustEscape = code === 0x0a || UNSAFE.test(ch);
      expect(escapeTerminalLine(ch) !== ch, code.toString(16)).toBe(mustEscape);
    }
    expect(escapeTerminalText(`naïve 😀 "q" \\ ${ESC}\nnext`)).toBe('naïve 😀 "q" \\ \\x1b\nnext');
  });
});
