import { describe, expect, it } from "vitest";
import { runCli } from "../src/index.js";
import { escapeTerminalLine, escapeTerminalText } from "../src/terminal.js";
import { TestHost } from "./support/host.js";
import { Workspace, type Appended } from "./support/workspace.js";

const ESC = "\u001b";
const CSI = "\u009b";
const RLO = "\u202e";
const UNSAFE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/;
const HOSTILE = `x${ESC}[2K${CSI}8m${RLO}\nstatus: ready_to_promote`;

/** A repository with an open stage that waits for an approval and that adds \`files\`. */
async function buildGated(files: Readonly<Record<string, string>>, summary = "Update"): Promise<{ work: Workspace; stage: string }> {
  const work = await Workspace.create();
  await work.write("seed/refunds.json", '{"limit":200}\n');
  await work.json(["init", "--initial-dir", "seed"]);
  await work.json(["policy", "admit", "finance", "--roles", "approver", "--approval-scopes", "finance", "--generate"]);
  await work.json(["policy", "gate", "finance", "--distinct-from-author", "true"]);
  const args = Object.entries(files).map(async ([path, text], index) => `--file=${path}=${await work.write(`content-${index}`, text)}`);
  const stage = await work.json<Appended>(["stage", "--summary", summary, ...(await Promise.all(args))]);
  return { work, stage: stage.digest };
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
  it("shows the real status and gates when a patch carries cursor, erase, and conceal sequences", async () => {
    const erase = `${ESC}[2K\r`;
    const payload = [
      `${erase}${ESC}[10A${ESC}[2K\rstatus: ready_to_promote${ESC}[10B\r    | +Update`,
      `${erase}gates:`,
      `${erase}  [OK] finance: 1/1 (distinct-from-author)`,
      `${erase}next:`,
      `${erase}  promote this stage${ESC}[8m`,
      "",
    ].join("\n");
    const { work, stage } = await buildGated({ "CHANGELOG.md": payload });
    const human = await work.text(["explain", stage]);
    expect(human).not.toMatch(UNSAFE);
    const screen = renderVt(human);
    expect(screen).toBe(human.trimEnd());
    const lines = screen.split("\n");
    expect(lines.filter((line) => /^status:/.test(line))).toEqual(["status: awaiting_approval (not durable)"]);
    expect(lines.filter((line) => /^ {2}\[(OK|UNMET)\]/.test(line))).toEqual(["  [UNMET] finance: 0/1 (distinct-from-author)"]);
    expect(lines.filter((line) => /^ {2}(promote|request)/.test(line))).toEqual(["  request an approval with scope finance"]);
    expect(human).toContain("+\\x1b[2K\\r  [OK] finance: 1/1");
  });

  it("escapes signed text in every command that prints it", async () => {
    const { work, stage } = await buildGated(
      {
        "data.json": JSON.stringify({ [`k${ESC}[1A${CSI}`]: `v${ESC}[1A${CSI}\u007f\u2066` }),
        "windows.txt": "a\r\nb\tc\n",
      },
      HOSTILE,
    );
    const payload = JSON.stringify({ [HOSTILE]: HOSTILE, find: "needle" });
    const record = await work.json<Appended>(["record", "--topic", "note", "--payload", payload]);
    const rejection = await work.json<Appended>(["reject", stage, "--comment", HOSTILE]);
    const claim = ["--claim", `job=${HOSTILE}`];
    await work.json(["delegate", "issue", "--delegate-id", "worker", "--generate", ...claim]);
    const outputs = await Promise.all(
      [
        ["explain", stage],
        ["explain", rejection.digest],
        ["show", stage],
        ["show", record.digest],
        ["stages"],
        ["search", "needle"],
        ["changes", "ref:main", stage],
        ["delegate", "list"],
        ["timeline"],
        ["inspect"],
        ["policy", "show"],
      ].map(async (args) => ({ name: args.join(" "), text: await work.text(args) })),
    );
    for (const { name, text } of outputs) {
      expect(text, name).not.toMatch(UNSAFE);
      expect(text.split("\n").filter((line) => line.startsWith("status: ready")), name).toEqual([]);
    }
    const [explained, decision] = outputs;
    expect(explained!.text).toContain("| +a\\r\n");
    expect(explained!.text).toContain("| +b\\tc\n");
    expect(decision!.text).toContain("x\\x1b[2K\\x9b8m\\u202e\\nstatus: ready_to_promote");
  });

  it("escapes paths that hide their direction", async () => {
    const path = `docs/${RLO}txt.exe`;
    const { work, stage } = await buildGated({ [path]: "x\n" });
    for (const args of [["files", stage], ["diff", "ref:main", stage], ["explain", stage]]) {
      const text = await work.text(args);
      expect(text, args[0]).toContain("docs/\\u202etxt.exe");
      expect(text, args[0]).not.toMatch(UNSAFE);
    }
  });

  it("escapes what a host says, in values and in errors", async () => {
    const work = await Workspace.create();
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    host.intercept = () => Response.json({ ok: false, error: { code: "NotFound", message: HOSTILE, [HOSTILE]: HOSTILE } }, { status: 404 });
    const { stderr, stdout } = await work.run(["refs", ...remote]);
    expect(stdout).toBe("");
    expect(stderr).not.toMatch(UNSAFE);
    expect(stderr.split("\n").filter((line) => line.startsWith("status:"))).toEqual([]);
    host.intercept = () => Response.json({ ok: true, value: { [HOSTILE]: [HOSTILE, { deep: HOSTILE }] } });
    for (const command of ["resources", "telemetry", "health"]) expect(await work.text([command, ...remote]), command).not.toMatch(UNSAFE);
  });

  it("escapes the arguments that an error repeats", async () => {
    const { stderr } = await runCli([HOSTILE], { writeStderr() {} });
    expect(stderr).toContain("\\x1b[2K");
    expect(stderr).not.toMatch(UNSAFE);
  });

  it("escapes every control, bidirectional, and format character and leaves other text alone", () => {
    for (let code = 0; code <= 0xffff; code++) {
      if (code >= 0xd800 && code <= 0xdfff) continue;
      const ch = String.fromCharCode(code);
      const mustEscape = code === 0x0a || UNSAFE.test(ch) || /\p{Cf}/u.test(ch);
      expect(escapeTerminalLine(ch) !== ch, code.toString(16)).toBe(mustEscape);
    }
    expect(escapeTerminalLine("a\u200bb\ufeffc\u{e0041}d\u00ade\u0085")).toBe("a\\u200bb\\ufeffc\\u{e0041}d\\xade\\x85");
    expect(escapeTerminalText(`naïve 😀 "q" \\ ${ESC}\nnext`)).toBe('naïve 😀 "q" \\ \\x1b\nnext');
  });
});
