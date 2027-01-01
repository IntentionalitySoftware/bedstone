import type { IncomingMessage } from "node:http";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { encodePath, hostBaseUrl, resolveRemoteEndpoint } from "../src/remote.js";
import { TestHost } from "./support/host.js";
import { Gateway } from "./support/server.js";
import { Workspace, type Appended } from "./support/workspace.js";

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
  expect(res.error.code).toBe("CliError");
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
    ["/fingerprint", { atSeq: "3" }, "/fingerprint", "&atSeq=3"],
    ["/search", { q: "a&b=c", cursor: "10" }, "/search", "&q=a%26b%3Dc&cursor=10"],
    ["/bundle", {}, "/bundle", ""],
    ["/checkpoint", {}, "/checkpoint", ""],
    [`/stages/${STAGE}/gates`, { asOfMs: "7" }, `/stages/${STAGE}/gates`, "&asOfMs=7"],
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

describe("hostBaseUrl and encodePath", () => {
  it.each([
    ["https://h.example/repos/demo", "https://h.example"],
    ["https://h.example/api/repos/demo/?k=v", "https://h.example/api?k=v"],
    ["https://h.example/only", "https://h.example/only"],
  ])("finds the host behind %s", (url, expected) => {
    expect(hostBaseUrl(url)).toBe(expected);
  });

  it("encodes each segment of a path and keeps its slashes", () => {
    expect(encodePath("docs/a b?#.md")).toBe("docs/a%20b%3F%23.md");
  });
});

describe("remote commands through a base URL with query parameters", () => {
  let work: Workspace;
  let gateway: Gateway;
  const run = (args: readonly string[], base: string) => work.run([...args, "--remote", base, "--token", "bearer-tok"], { fetch: globalThis.fetch });

  beforeAll(async () => {
    work = await Workspace.create();
    const host = new TestHost({ now: () => work.now, token: "bearer-tok" });
    gateway = await Gateway.start(host, /^\/gateway\/[^/]*\/?request/, ["token", "env", "pin"]);
    expect((await run(["init"], `${gateway.origin}/gateway/request`)).exitCode).toBe(0);
    await work.write("hello.txt", "hello\n");
  });

  afterAll(() => gateway.stop());

  beforeEach(() => {
    gateway.requests.length = 0;
    gateway.respond = undefined;
  });

  it.each([
    ["no query", "/gateway/request", {}],
    ["a query", `/gateway/request?token=${ENCODED}&env=dev`, { token: SECRET, env: "dev" }],
    ["a trailing slash and a query", `/gateway/request/?token=${ENCODED}&env=dev`, { token: SECRET, env: "dev" }],
  ])("reads and writes with %s", async (name, suffix, baseQuery) => {
    const base = gateway.origin + suffix;
    const file = await work.write(`${name}.txt`, `hello ${name}\n`);
    const json = async <T>(args: readonly string[]): Promise<T> => {
      const result = await run([...args, "--json"], base);
      expect(result.exitCode, result.stdout).toBe(0);
      return result.json as T;
    };
    await json(["files", "--ref", "main", "--prefix", "docs/"]);
    const stage = await json<Appended>(["stage", "--file", `new.txt=${file}`]);
    await json(["gates", stage.digest, "--as-of-ms", "1798700900000"]);
    await json(["export", "--out", "out.ndjson"]);

    expect(gateway.requests.map(({ method, url }) => `${method} ${url.pathname}`)).toEqual([
      "GET /gateway/request/files",
      "GET /gateway/request/bundle",
      "PUT /gateway/request/blobs",
      "POST /gateway/request/artifacts",
      `GET /gateway/request/stages/${stage.digest}/gates`,
      "GET /gateway/request/bundle",
    ]);
    expect(gateway.requests.map(({ url }) => Object.fromEntries(url.searchParams))).toEqual([
      { ...baseQuery, ref: "main", prefix: "docs", limit: "1000" },
      { ...baseQuery, blobs: "none" },
      baseQuery,
      baseQuery,
      { ...baseQuery, asOfMs: "1798700900000" },
      baseQuery,
    ]);
    expect(new Set(gateway.requests.map(({ authorization }) => authorization))).toEqual(new Set(["Bearer bearer-tok"]));
  });

  it.each([
    ["a plain failure", () => ({ status: 500, body: "boom" })],
    ["a dropped connection", () => "hang up" as const],
    ["an unexpected success body", () => ({ status: 200, body: { hello: 1 } })],
    [
      "an error that repeats the request URL, its headers, and the decoded token",
      (request: IncomingMessage) => ({
        status: 403,
        body: {
          ok: false,
          error: { code: "Forbidden", message: `Refused ${request.url} ${request.headers.authorization}`, path: SECRET, expected: SECRET, actual: "dev" },
        },
      }),
    ],
  ])("keeps base URL and bearer secrets out of the output after %s", async (_name, reply) => {
    gateway.respond = reply;
    const base = `${gateway.origin}/gateway/actor@path-token/request?token=${ENCODED}&pin=9731`;
    for (const args of [["files"], ["export", "--out", "never.ndjson"], ["stage", "--file", "hello.txt"], ["sync", "--dir", "copy"]]) {
      for (const flags of [[], ["--json"]]) {
        const { exitCode, stdout, stderr } = await run([...args, ...flags], base);
        expect(exitCode).toBe(1);
        for (const secret of [SECRET, ENCODED, "s3cret", "9731", "path-token", "bearer-tok"]) {
          expect(stdout + stderr).not.toContain(secret);
        }
      }
    }
    expect(gateway.requests.every(({ url }) => url.searchParams.get("token") === SECRET)).toBe(true);
  });

  it("keeps secrets out of write errors and still says which endpoint failed", async () => {
    for (const [method, path] of [["PUT", "blobs"], ["POST", "artifacts"]] as const) {
      await work.write("write.txt", `write ${method}\n`);
      gateway.respond = (request) => (request.method === method ? { status: 400, body: null } : undefined);
      const { stderr } = await run(["stage", "--file", "write.txt"], `${gateway.origin}/gateway/request?token=${ENCODED}`);
      expect(stderr.split("\n")[0]).toBe(`Error [CliError]: Remote ${method} ${gateway.origin}/gateway/request/${path} failed with HTTP 400`);
      expect(stderr.includes("outcome: unknown")).toBe(method === "POST");
    }
  });

  it("repeats an upload that failed for a moment, and never repeats an artifact", async () => {
    await work.write("retry.txt", "retry\n");
    let uploads = 0;
    gateway.respond = ({ method }) => (method === "PUT" && ++uploads < 3 ? { status: 503, body: null } : undefined);
    const base = `${gateway.origin}/gateway/request`;
    expect((await run(["stage", "--file", "retry.txt"], base)).exitCode).toBe(0);
    expect(uploads).toBe(3);

    gateway.requests.length = 0;
    gateway.respond = ({ method }) => (method === "POST" ? { status: 503, body: null } : undefined);
    expect((await run(["record", "--topic", "note"], base)).exitCode).toBe(1);
    expect(gateway.requests.filter(({ method }) => method === "POST")).toHaveLength(1);
  });

  it("sends nothing to an unusable URL, or with a token that would split a header", async () => {
    for (const url of ["file:///etc/passwd", "http://example.com/repos/x", "https://u:p@h.example/repos/x", "https://h.example/x#f", "nope"]) {
      expect((await work.failure(["refs", "--remote", url])).code).toBe("CliError");
      expect((await work.failure(["record", "--topic", "note", "--remote", url])).code).toBe("CliError");
    }
    const token = "a\r\nX-Evil: 1";
    expect((await work.failure(["refs", "--remote", "https://h.example/repos/x", "--token", token])).message).toContain("CR or LF");
  });
});
