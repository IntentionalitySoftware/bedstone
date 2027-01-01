import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { createServer, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DEFAULT_TIMEOUT_MS } from "../src/remote.js";
import { TestHost } from "./support/host.js";
import { Workspace } from "./support/workspace.js";

let work: Workspace;
const servers: Server[] = [];
beforeEach(async () => {
  work = await Workspace.create();
  work.fetch = globalThis.fetch;
});
afterEach(async () => {
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    await new Promise((closed) => server.close(closed));
  }
});

async function listen(handle: RequestListener): Promise<string> {
  const server = createServer(handle);
  servers.push(server);
  await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

describe("a host that does not behave", () => {
  it("cannot hold a command up, before its answer or in the middle of it", async () => {
    const silent = await listen(() => {});
    const stalling = await listen((_, response) => void response.write('{"ok":true,'));
    for (const origin of [silent, stalling]) {
      for (const command of [["health"], ["sync"], ["refs"]]) {
        const startedAt = performance.now();
        const { code, message } = await work.failure([...command, "--remote", `${origin}/repos/x`, "--timeout-ms", "150"]);
        expect([code, message]).toEqual(["CliError", expect.stringContaining("nothing arrived for 150 ms")]);
        expect(performance.now() - startedAt).toBeLessThan(5_000);
      }
    }
    expect((await work.failure(["health", "--remote", silent, "--timeout-ms", "0"])).message).toContain("--timeout-ms takes 1 to");
  });

  it("may take longer than the timeout in all while something keeps arriving", async () => {
    const answer = JSON.stringify({ ok: true, value: { status: "ok" } });
    const slow = await listen((_, response) => {
      let at = 0;
      const timer = setInterval(() => {
        if (at >= answer.length) {
          clearInterval(timer);
          return void response.end();
        }
        response.write(answer.slice(at, (at += 4)));
      }, 60);
    });
    const startedAt = performance.now();
    expect(await work.json(["health", "--remote", slow, "--timeout-ms", "400"])).toEqual({ status: "ok" });
    expect(performance.now() - startedAt).toBeGreaterThan(400);
  });

  it("is waited for 45 seconds unless told otherwise, as the help, the README, the site, and the specification say", async () => {
    expect(DEFAULT_TIMEOUT_MS).toBe(45_000);
    expect(await work.text(["--help"])).toContain(`(default: ${DEFAULT_TIMEOUT_MS})`);
    const read = (path: string): Promise<string> => readFile(new URL(`../../../${path}`, import.meta.url), "utf8");
    expect(await read("packages/cli/README.md")).toContain("sends nothing for 45 seconds");
    expect(await read("site/src/pages/cli.astro")).toContain("Default: 45000.");
    expect(await read("specs/v0.3.md")).toContain("`--timeout-ms`, default 45,000");
  });

  it("cannot fill the memory, whether or not it says how much it sends", async () => {
    let sent = 0;
    const endless = await listen((_, response) => {
      const chunk = Buffer.alloc(65_536, " ");
      const write = (): void => {
        while (!response.destroyed && response.write(chunk)) sent += chunk.length;
      };
      response.on("drain", write);
      write();
    });
    const declared = await listen((_, response) => void response.writeHead(200, { "content-length": 2 ** 40 }).write(" "));
    for (const [origin, option] of [[endless, ["--max-response-bytes", "1000000"]], [declared, []]] as const) {
      for (const command of [["health"], ["sync"]]) {
        const { code, message } = await work.failure([...command, "--remote", `${origin}/repos/x`, ...option]);
        expect([code, message]).toEqual(["CliError", expect.stringMatching(/has more than [0-9]+ bytes/)]);
      }
    }
    expect(sent).toBeLessThan(100_000_000);
  });

  it("cannot send a request on to somewhere else", async () => {
    const reached: string[] = [];
    const elsewhere = await listen((request, response) => {
      reached.push(request.url!);
      response.end('{"ok":true,"value":{"status":"ok"}}');
    });
    for (const status of [301, 302, 303, 307, 308]) {
      const origin = await listen((request, response) => void response.writeHead(status, { location: `${elsewhere}${request.url}?secret=1` }).end());
      for (const command of [["health"], ["erase", "--confirm", `bedstone:${"0".repeat(64)}`]]) {
        const { code, message } = await work.failure([...command, "--remote", `${origin}/repos/x`]);
        expect([code, message]).toEqual(["CliError", expect.stringContaining(`redirects elsewhere (HTTP ${status})`)]);
        expect(message).not.toContain("secret");
      }
    }
    expect(reached).toEqual([]);
  });

  it("gets the same error for an answer of the wrong shape, on every route", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    const digest = "a".repeat(64);
    host.intercept = () => Response.json({ ok: true, value: { nope: 1 } });
    for (const args of [["timeline"], ["files"], ["explain", digest], ["refs"], ["stages"], ["gates", digest], ["show", digest], ["fingerprint"], ["blame", digest, "a"],
      ["diff", digest, digest], ["changes", digest, digest], ["search", "x"], ["log", "--ref", "events"], ["checkpoint"], ["repos"], ["export", "--since-seq", "1", "--out", "x"], ["show", "aaaa"]]) {
      const { code, message } = await work.failure([...args, ...remote]);
      expect([args, code, message]).toEqual([args, "CliError", expect.stringMatching(/^Unexpected response from GET /)]);
    }
    // Members inside an answer that only the text for people needs.
    host.intercept = () => Response.json({ ok: true, value: { from: digest, to: digest } });
    expect(await work.run(["diff", digest, digest, ...remote])).toMatchObject({ exitCode: 1, stderr: expect.stringContaining("Unexpected response from GET /diff") });
  });
});

describe("a reader that stops reading", () => {
  it("ends the program quietly", async () => {
    await work.write("big/a.txt", "x".repeat(3_000_000));
    await work.json(["init", "--initial-dir", "big"]);
    const child = spawn(process.execPath, [fileURLToPath(new URL("../dist/bin.js", import.meta.url)), "export"], {
      cwd: work.dir,
      env: { ...process.env, NODE_NO_WARNINGS: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (text) => (stderr += text));
    child.stdout.once("data", () => child.stdout.destroy());
    await new Promise((closed) => child.once("close", closed));
    expect(stderr).toBe("");
  });
});
