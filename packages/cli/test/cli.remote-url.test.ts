import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { runCli, type CliIo } from "../src/index.js";
import { resolveRemoteEndpoint } from "../src/remote.js";

const SECRET = "gw+tok/en=s3cret&more";
const ENCODED = encodeURIComponent(SECRET);
const STAGE = "a".repeat(64);

function endpoint(base: string, path: string, query?: Record<string, string>) {
  const res = resolveRemoteEndpoint(base, path, query);
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

function refusal(base: string): string {
  const res = resolveRemoteEndpoint(base, "/refs");
  if (res.ok) throw new Error(`expected a refusal, got ${res.value.url}`);
  expect(res.error.code).toBe("InvalidManifest");
  return res.error.message;
}

describe("resolveRemoteEndpoint", () => {
  it.each([
    ["https://bedstone.dev", "https://bedstone.dev/files"],
    ["https://bedstone.dev/", "https://bedstone.dev/files"],
    ["https://bedstone.dev/repos/x", "https://bedstone.dev/repos/x/files"],
    ["https://bedstone.dev/repos/x///", "https://bedstone.dev/repos/x/files"],
    ["https://bedstone.dev/repos/x?", "https://bedstone.dev/repos/x/files"],
    ["http://[::1]:8787/a%2Fb/c", "http://[::1]:8787/a%2Fb/c/files"],
  ])("joins the endpoint path onto %s", (base, expected) => {
    expect(endpoint(base, "/files").url).toBe(expected);
    expect(endpoint(base, "files").url).toBe(expected);
    expect(endpoint(base, "//files").url).toBe(expected);
    expect(endpoint(base, "/files", { ref: "main" }).url).toBe(`${expected}?ref=main`);
  });

  it.each([
    ["/files", {}, "/files", ""],
    ["/files/docs/a%20b.md", { ref: "feat/x y" }, "/files/docs/a%20b.md", "&ref=feat%2Fx+y"],
    ["/artifacts", {}, "/artifacts", ""],
    ["/blobs", { sha256: STAGE }, "/blobs", `&sha256=${STAGE}`],
    ["/search", { q: "a&b=c", cursor: "10" }, "/search", "&q=a%26b%3Dc&cursor=10"],
    ["/bundle", {}, "/bundle", ""],
    ["/checkpoint", {}, "/checkpoint", ""],
    [`/stages/${STAGE}/gates`, { ref: "main" }, `/stages/${STAGE}/gates`, "&ref=main"],
  ] as [string, Record<string, string>, string, string][])(
    "keeps the base query for %s",
    (path, query, expectedPath, expectedQuery) => {
      for (const slash of ["", "/"]) {
        const base = `http://127.0.0.1:9/gateway/request${slash}?token=secret&env=dev`;
        expect(endpoint(base, path, query)).toEqual({
          url: `http://127.0.0.1:9/gateway/request${expectedPath}?token=secret&env=dev${expectedQuery}`,
          label: `http://127.0.0.1:9/gateway/request${expectedPath}`,
        });
      }
    },
  );

  it("keeps base parameters byte for byte, including repeated and valueless ones", () => {
    const query = "k=a%2Cb%20c&k=a+b&flag&sig=x%2By%3D%3D";
    expect(endpoint(`https://bedstone.dev/r?${query}`, "/files", { ref: "main" }).url).toBe(
      `https://bedstone.dev/r/files?${query}&ref=main`,
    );
  });

  it("lets the endpoint win when the base URL sets the same parameter", () => {
    const { url } = endpoint("https://bedstone.dev/r?ref=old&token=t&%72ef=older", "/files", { ref: "main" });
    expect(url).toBe("https://bedstone.dev/r/files?token=t&ref=main");
  });

  it("refuses unusable base URLs without repeating their secrets", () => {
    for (const base of [
      `not a url?token=${SECRET}`,
      `/repos/x?token=${SECRET}`,
      `ftp://bedstone.dev/x?token=${SECRET}`,
      `http://bedstone.dev/x?token=${SECRET}`,
      `https://user:${ENCODED}@bedstone.dev/x`,
      `https://bedstone.dev/x?token=${SECRET}#frag`,
      `https://bedstone.dev/x#${SECRET}`,
      "https://bedstone.dev/x#",
    ]) {
      const message = refusal(base);
      expect(message).not.toContain(SECRET);
      expect(message).not.toContain(ENCODED);
    }
    expect(refusal("https://bedstone.dev/x#frag")).toContain("fragment");
  });

  it("hides a token that a gateway carries in the path", () => {
    const base = "https://bedstone.dev/gateway/actor-1@path-token/request?rvt-namespace=prod";
    expect(endpoint(base, "/files/@scope/a.md")).toEqual({
      url: "https://bedstone.dev/gateway/actor-1@path-token/request/files/@scope/a.md?rvt-namespace=prod",
      label: "https://bedstone.dev/gateway/actor-1@[redacted]/request/files/@scope/a.md",
    });
  });
});

describe("remote commands through a base URL with query parameters", () => {
  let dir: string;
  let repoDir: string;
  let server: Server;
  let origin: string;
  let bundle: string;
  let requests: { method: string; url: URL; authorization: string | undefined }[] = [];
  let respond: ((req: IncomingMessage) => { status: number; body: unknown } | "hang up") | undefined;

  const io: Partial<CliIo> = { env: {}, writeStdout() {}, writeStderr() {} };
  const run = (args: string[], base: string) =>
    runCli([...args, "--remote", base, "--token", "bearer-tok"], { ...io, cwd: dir });
  const summary = () => requests.map((r) => `${r.method} ${r.url.pathname}`);

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "bedstone-remote-url-"));
    repoDir = join(dir, "repo");
    const file = join(dir, "bundle.ndjson");
    for (const args of [
      ["init", "--dir", repoDir, "--key-id", "founder", "--json"],
      ["export", "--dir", repoDir, "--out", file, "--json"],
    ]) {
      expect((await runCli(args, { ...io, cwd: dir })).exitCode).toBe(0);
    }
    bundle = await readFile(file, "utf8");

    server = createServer((req, res) => {
      const url = new URL(req.url!, "http://127.0.0.1");
      requests.push({ method: req.method!, url, authorization: req.headers.authorization });
      req.resume().on("end", () => {
        const custom = respond?.(req);
        if (custom === "hang up") return void req.socket.destroy();
        if (custom === undefined && url.pathname.endsWith("/bundle")) return void res.end(bundle);
        const value = url.pathname.endsWith("/files")
          ? { bedstoneId: "b", ref: "main", prefix: "", entries: [], count: 0, inline: false, inlineBytes: 0, truncated: false, nextCursor: null }
          : { stageDigest: STAGE, targetRef: "main", ready: true, missingScopes: [], gates: [], rejected: false, ungatedRejectionDigests: [] };
        res.statusCode = custom?.status ?? 200;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(custom?.body ?? { ok: true, value }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  });

  beforeEach(() => {
    requests = [];
    respond = undefined;
  });

  it.each([
    ["no query", "/gateway/request", {}],
    ["a query", `/gateway/request?token=${ENCODED}&env=dev`, { token: SECRET, env: "dev" }],
    ["a trailing slash and a query", `/gateway/request/?token=${ENCODED}&env=dev`, { token: SECRET, env: "dev" }],
  ])("reads and writes with %s", async (_name, suffix, baseQuery) => {
    const base = origin + suffix;
    const work = join(dir, "hello.txt");
    await writeFile(work, `hello ${suffix}\n`);
    const key = join(repoDir, ".bedstone", "keys", "founder.json");
    for (const args of [
      ["files", "--ref", "main", "--prefix", "docs/", "--json"],
      ["stage", "status", STAGE, "--ref", "main", "--json"],
      ["export", "--out", join(dir, `out-${requests.length}-${_name.length}.ndjson`), "--json"],
      ["stage", "--file", work, "--key", key, "--json"],
    ]) {
      const res = await run(args, base);
      expect(res.exitCode, res.stdout).toBe(0);
    }

    expect(summary()).toEqual([
      "GET /gateway/request/files",
      `GET /gateway/request/stages/${STAGE}/gates`,
      "GET /gateway/request/bundle",
      "GET /gateway/request/bundle",
      "PUT /gateway/request/blobs",
      "POST /gateway/request/artifacts",
    ]);
    const queries = requests.map((r) => Object.fromEntries(r.url.searchParams));
    expect(queries[0]).toMatchObject({ ...baseQuery, ref: "main", prefix: "docs/" });
    expect(queries[1]).toEqual({ ...baseQuery, ref: "main" });
    expect(queries[2]).toEqual(baseQuery);
    expect(queries[4]).toEqual({ ...baseQuery, sha256: expect.stringMatching(/^[0-9a-f]{64}$/) });
    expect(queries[5]).toEqual(baseQuery);
    expect(new Set(requests.map((r) => r.authorization))).toEqual(new Set(["Bearer bearer-tok"]));
  });

  it.each([
    ["a plain failure", () => ({ status: 500, body: "boom" })],
    ["a dropped connection", () => "hang up" as const],
    ["an unexpected success body", () => ({ status: 200, body: { hello: 1 } })],
    [
      "an error that repeats the request URL and the decoded token",
      (req: IncomingMessage) => ({
        status: 403,
        body: { ok: false, error: { code: "BindingMismatch", message: `Refused ${req.url}`, field: SECRET, expected: SECRET, actual: "dev" } },
      }),
    ],
  ])("keeps base URL secrets out of the output after %s", async (_name, reply) => {
    respond = reply;
    const base = `${origin}/gateway/actor@path-token/request?token=${ENCODED}&pin=9731`;
    const key = join(repoDir, ".bedstone", "keys", "founder.json");
    const commands = [
      ["files"],
      ["export", "--out", join(dir, "never.ndjson")],
      ["stage", "--file", join(dir, "hello.txt"), "--key", key],
    ];
    for (const args of commands) {
      for (const flags of [[], ["--json"]]) {
        const res = await run([...args, ...flags], base);
        const output = res.stdout + res.stderr;
        expect(res.exitCode).toBe(1);
        for (const secret of [SECRET, ENCODED, "s3cret", "9731", "path-token"]) {
          expect(output).not.toContain(secret);
        }
      }
    }
    expect(requests.every((r) => r.url.searchParams.get("token") === SECRET)).toBe(true);
  });

  it("keeps secrets out of write errors and still says which endpoint failed", async () => {
    await writeFile(join(dir, "write.txt"), "write\n");
    const key = join(repoDir, ".bedstone", "keys", "founder.json");
    for (const failing of ["PUT", "POST"]) {
      respond = (req) => (req.method === failing ? { status: 400, body: null } : undefined) as never;
      const res = await run(
        ["stage", "--file", join(dir, "write.txt"), "--key", key],
        `${origin}/gateway/request?token=${ENCODED}`,
      );
      const path = failing === "PUT" ? "blobs" : "artifacts";
      expect(res.stderr).toBe(
        `Error [InvalidManifest]: Remote ${failing} ${origin}/gateway/request/${path} failed with HTTP 400\n`,
      );
    }
  });
});
