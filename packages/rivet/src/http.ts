import { bytesToBase64Url, canonicalizeJcs, ok, type Result } from "@bedstone/core";
import { discardBody } from "./body.js";
import { repoId as isRepoId } from "./check.js";
import { httpStatusOf, invalidRequest, refuse, type Refusal } from "./errors.js";
import { SubmittedBody, UploadedBlob, type BedstoneHost } from "./host.js";
import type { Limits } from "./limits.js";
import type { FileContent, FileList, FingerprintAnswer, DurableState, OperationName, Operations, StoredArtifact } from "./operations.js";

type Kind = "text" | "integer" | "boolean" | "list";
type Query = Readonly<Record<string, string | number | boolean | readonly string[] | undefined>>;

/** What a successful response carries besides its value. */
interface Reply {
  readonly etag?: string;
  /** Fixed by a digest, so it can be cached for good. */
  readonly immutable?: boolean;
  readonly body?: BodyInit;
  readonly headers?: Readonly<Record<string, string>>;
}

interface Route<K extends OperationName = OperationName> {
  readonly method: "GET" | "POST" | "PUT";
  /** Segments of the path. `:name` takes one of them, and `*name` takes the rest. */
  readonly path: string;
  readonly operation: K | ((query: Query) => OperationName);
  readonly query?: Readonly<Record<string, Kind>>;
  readonly input?: (query: Query, names: Readonly<Record<string, string>>) => unknown;
  readonly body?: "json" | "manifest" | "bytes";
  readonly reply?: (value: Operations[K]["output"], query: Query, names: Readonly<Record<string, string>>, limits: Limits) => Reply;
}

const route = <K extends OperationName>(definition: Route<K>): Route => definition as unknown as Route;

/** The named members of `query` that are present. */
function pick(query: Query, ...names: readonly string[]): Record<string, unknown> {
  return Object.fromEntries(names.filter((name) => query[name] !== undefined).map((name) => [name, query[name]]));
}

const SUBJECT = { ref: "text", digest: "text" } as const;
const BOUNDS = { maxChanges: "integer", maxJsonBytes: "integer", maxTextPatchBytes: "integer" } as const;
/** Both or neither of `ref` and `digest` is a malformed subject, which the operation reports. */
const subject = (query: Query) => ({ subject: pick(query, "ref", "digest") });
const boundsOf = (query: Query, ...names: readonly string[]) => {
  const bounds = pick(query, ...names);
  return Object.keys(bounds).length > 0 ? { bounds } : {};
};

function externalTarget(query: Query): Record<string, unknown> {
  const { externalTarget: target, ...rest } = query;
  if (typeof target !== "string") return pick(rest, ...Object.keys(rest));
  const slash = target.indexOf("/");
  return {
    ...pick(rest, ...Object.keys(rest)),
    externalTarget: slash === -1 ? { repoId: target } : { repoId: target.slice(0, slash), digest: target.slice(slash + 1) },
  };
}

const ROUTES: readonly Route[] = [
  route({ method: "POST", path: "inception", operation: "submitArtifact", body: "manifest" }),
  route({ method: "POST", path: "artifacts", operation: "submitArtifact", body: "manifest" }),
  route({ method: "PUT", path: "blobs", operation: "putBlob", body: "bytes" }),
  route({ method: "PUT", path: "blobs/:sha256", operation: "putBlob", body: "bytes" }),
  route({
    method: "GET",
    path: "artifacts/:digest",
    operation: "getArtifact",
    input: (_, { digest }) => ({ digest }),
    reply: ({ digest }: StoredArtifact) => ({ etag: digest, immutable: true }),
  }),
  route({
    method: "GET",
    path: "blobs/:sha256",
    operation: "getBlob",
    input: (_, { sha256 }) => ({ sha256 }),
    reply: (bytes: Uint8Array, _, { sha256 }) => ({
      etag: sha256!,
      immutable: true,
      body: new Uint8Array(bytes),
      headers: { "content-type": "application/octet-stream" },
    }),
  }),
  route({
    method: "GET",
    path: "files",
    operation: "listFiles",
    query: { ...SUBJECT, prefix: "text", inline: "integer", limit: "integer", cursor: "text" },
    input: (query) => ({ ...subject(query), ...pick(query, "prefix", "inline", "limit", "cursor") }),
    reply: ({ digest }: FileList, query) => ({ etag: digest, immutable: query["digest"] !== undefined }),
  }),
  route({
    method: "GET",
    path: "files/*path",
    operation: "getFile",
    query: SUBJECT,
    input: (query, { path }) => ({ ...subject(query), path }),
    reply: ({ sha256, bytes, mode, digest }: FileContent, query) => ({
      etag: sha256,
      immutable: query["digest"] !== undefined,
      body: new Uint8Array(bytes),
      headers: { "content-type": "application/octet-stream", "x-bedstone-mode": mode, "x-bedstone-digest": digest },
    }),
  }),
  route({ method: "GET", path: "log", operation: "getLogEntries", query: { ref: "text", start: "integer", end: "integer" } }),
  route({
    method: "GET",
    path: "state",
    operation: "getState",
    reply: ({ fingerprint }: DurableState) => ({ etag: fingerprint.stateFingerprint }),
  }),
  route({
    method: "GET",
    path: "fingerprint",
    operation: "getFingerprint",
    query: { atSeq: "integer" },
    reply: ({ fingerprint, logId, atSeq }: FingerprintAnswer) => ({ etag: `${fingerprint.stateFingerprint}/${logId}/${atSeq}` }),
  }),
  route({ method: "GET", path: "refs", operation: "getRefs" }),
  route({
    method: "GET",
    path: "stages",
    operation: "getStages",
    query: {
      targetRef: "text",
      authorKeyId: "text",
      delegation: "text",
      status: "text",
      asOfMs: "integer",
      afterSeq: "integer",
      limit: "integer",
      includeManifest: "boolean",
    },
  }),
  route({
    method: "GET",
    path: "stages/:digest/gates",
    operation: "getStageGates",
    query: { asOfMs: "integer" },
    input: (query, { digest }) => ({ digest, ...pick(query, "asOfMs") }),
  }),
  route({
    method: "GET",
    path: "timeline",
    operation: "getTimeline",
    query: {
      ref: "text",
      kind: "text",
      topic: "text",
      series: "text",
      authorKeyId: "text",
      targetDigest: "text",
      externalTarget: "text",
      sinceSeq: "integer",
      beforeSeq: "integer",
      order: "text",
      limit: "integer",
    },
    input: externalTarget,
  }),
  route({
    method: "GET",
    path: "diff",
    operation: ({ content }) => (content === true ? "changes" : "diff"),
    query: { from: "text", to: "text", content: "boolean", maxEntries: "integer", ...BOUNDS },
    input: (query) => ({ ...pick(query, "from", "to"), ...boundsOf(query, "maxEntries", ...Object.keys(BOUNDS)) }),
  }),
  route({
    method: "GET",
    path: "blame",
    operation: "blame",
    query: { ...SUBJECT, path: "text", start: "integer", end: "integer" },
    input: (query) => ({ ...subject(query), ...pick(query, "path", "start", "end") }),
  }),
  route({
    method: "GET",
    path: "explain",
    operation: "explainArtifact",
    query: { ...SUBJECT, asOfMs: "integer", ...BOUNDS },
    input: (query) => ({ ...subject(query), ...pick(query, "asOfMs"), ...boundsOf(query, ...Object.keys(BOUNDS)) }),
  }),
  route({
    method: "GET",
    path: "search",
    operation: "search",
    query: { q: "text", ...SUBJECT, pathPrefix: "text", kinds: "list", limit: "integer", cursor: "text" },
  }),
  route({
    method: "GET",
    path: "bundle",
    operation: "exportBundle",
    query: { sinceSeq: "integer", logId: "text", baseStateFingerprint: "text", checkpointsAfter: "integer", blobs: "text" },
    reply: (lines, _, __, { timeouts }) => ({ body: streamOf(lines, timeouts.bodyReadTimeoutMs), headers: { "content-type": "application/x-ndjson" } }),
  }),
  route({ method: "GET", path: "checkpoint", operation: "getCheckpoint" }),
  route({ method: "GET", path: "checkpoints", operation: "getCheckpoints", query: { afterVersion: "integer", limit: "integer" } }),
  route({ method: "GET", path: "health", operation: "getHealth" }),
  route({ method: "GET", path: "resources", operation: "getResources" }),
  route({ method: "GET", path: "telemetry", operation: "getTelemetry" }),
  route({ method: "POST", path: "gc-stages", operation: "gcStages" }),
  route({ method: "POST", path: "verify-and-rebuild", operation: "verifyAndRebuild" }),
  route({ method: "POST", path: "tokens", operation: "createToken", body: "json" }),
  route({ method: "POST", path: "erase", operation: "erase", body: "json" }),
];

/** A stream that fails is cut off, so its reader sees that the end record is missing. */
function streamOf(lines: AsyncGenerator<Result<string>>, maxLineMs: number): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  let timer: ReturnType<typeof setTimeout> | undefined;
  return new ReadableStream({
    async pull(controller) {
      clearTimeout(timer);
      const next = await lines.next();
      if (next.done) return controller.close();
      if (!next.value.ok) {
        await lines.return(undefined);
        return controller.close();
      }
      controller.enqueue(encoder.encode(next.value.value));
      // A reader that stops reading would keep an operation slot and the blobs of the bundle for good.
      timer = setTimeout(() => {
        controller.error(new Error("The bundle was not read in time"));
        void lines.return(undefined);
      }, maxLineMs);
    },
    async cancel() {
      clearTimeout(timer);
      await lines.return(undefined);
    },
  });
}

/** Canonical JSON, so that every host sends the same bytes for the same value. Bytes are base64url (§2.4). */
function serialize(result: Result<unknown>): string {
  const plain = (value: unknown): unknown => {
    if (value instanceof Uint8Array) return bytesToBase64Url(value);
    if (Array.isArray(value)) return value.map(plain);
    if (typeof value !== "object" || value === null) return value;
    return Object.fromEntries(Object.entries(value).flatMap(([name, member]) => (member === undefined ? [] : [[name, plain(member)]])));
  };
  const value = plain(result);
  const canonical = canonicalizeJcs(value);
  return canonical.ok ? canonical.value : JSON.stringify(value);
}

function refusal({ error }: Refusal): Response {
  const headers = new Headers({ "content-type": "application/json", "cache-control": "no-store" });
  if (error.code === "RateLimited") headers.set("retry-after", String(Math.ceil(error.retryAfterMs / 1000)));
  return new Response(serialize({ ok: false, error }), { status: httpStatusOf(error), headers });
}

function matchPath(pattern: string, segments: readonly string[]): Record<string, string> | undefined {
  const names: Record<string, string> = {};
  const parts = pattern.split("/");
  for (const [i, part] of parts.entries()) {
    if (part.startsWith("*")) {
      names[part.slice(1)] = segments.slice(i).join("/");
      return names[part.slice(1)] === "" ? undefined : names;
    }
    if (part.startsWith(":") && segments[i]) names[part.slice(1)] = segments[i];
    else if (part !== segments[i]) return undefined;
  }
  return parts.length === segments.length ? names : undefined;
}

function readQuery(params: URLSearchParams, kinds: Readonly<Record<string, Kind>>): Result<Query> {
  const query: Record<string, string | number | boolean | readonly string[]> = {};
  for (const [name, value] of params) {
    const kind = Object.hasOwn(kinds, name) ? kinds[name] : undefined;
    if (kind === undefined) return invalidRequest(`"${name}" is not a parameter of this request`, name);
    if (Object.hasOwn(query, name)) return invalidRequest(`"${name}" is given more than once`, name);
    if (kind === "integer") {
      const number = /^(0|[1-9][0-9]{0,15})$/.test(value) ? Number(value) : Number.NaN;
      if (!Number.isSafeInteger(number)) return invalidRequest(`"${name}" is an integer`, name);
      query[name] = number;
    } else if (kind === "boolean") {
      if (value !== "true" && value !== "false") return invalidRequest(`"${name}" is true or false`, name);
      query[name] = value === "true";
    } else {
      query[name] = kind === "list" ? value.split(",") : value;
    }
  }
  return ok(query);
}

function bearerToken(request: Request): string | undefined {
  return /^bearer +([^ ]+) *$/i.exec(request.headers.get("authorization") ?? "")?.[1];
}

/** Whether `If-None-Match` names this validator. It compares weakly, as RFC 9110 asks for. */
function isUnmodified(request: Request, etag: string): boolean {
  const header = request.headers.get("if-none-match");
  return header?.split(",").some((part) => part.trim() === "*" || part.trim().replace(/^W\//, "") === `"${etag}"`) ?? false;
}

function respond(request: Request, { etag, immutable, body, headers = {} }: Reply, value: unknown): Response {
  const all = new Headers({ "content-type": "application/json", "cache-control": "no-store", ...headers });
  if (etag !== undefined) {
    all.set("etag", `"${etag}"`);
    all.set("cache-control", immutable ? "private, max-age=31536000, immutable" : "private, no-cache");
    if (isUnmodified(request, etag)) {
      all.delete("content-type");
      return new Response(null, { status: 304, headers: all });
    }
  }
  return new Response(body ?? serialize({ ok: true, value }), { headers: all });
}

/** Serves the routes of §21.1, at the root and under `/repos/{repo}` for this repository. */
export async function serve(host: BedstoneHost, request: Request, repoKey: string): Promise<Response> {
  const answer = await dispatch(host, request, repoKey);
  // A body that nobody read would keep the connection from being used again.
  await discardBody(request, host.limits.budgets.maxJsonRequestBytes, host.limits);
  return answer;
}

async function dispatch(host: BedstoneHost, request: Request, repoKey: string): Promise<Response> {
  const url = new URL(request.url);
  let segments: string[];
  try {
    segments = url.pathname.slice(1).split("/").map(decodeURIComponent);
  } catch {
    return refusal(invalidRequest("The path is not valid percent-encoding"));
  }
  const addressed = segments[0] === "repos" && segments.length > 2 ? segments[1]! : undefined;
  if (addressed !== undefined) segments = segments.slice(2);
  for (const candidate of ROUTES) {
    const names = candidate.method === request.method ? matchPath(candidate.path, segments) : undefined;
    if (names) return handle(host, request, url, candidate, names, { repo: addressed, repoKey });
  }
  return refusal(refuse("NotFound", "There is no such route"));
}

async function handle(
  host: BedstoneHost,
  request: Request,
  url: URL,
  { operation, query: kinds = {}, input, body, path, reply }: Route,
  names: Readonly<Record<string, string>>,
  address: { readonly repo: string | undefined; readonly repoKey: string },
): Promise<Response> {
  const query = readQuery(url.searchParams, kinds);
  const name = typeof operation === "function" ? operation(query.ok ? query.value : {}) : operation;
  const { budgets } = host.limits;
  let release = (): void => {};
  try {
    const result = await host.call(name, bearerToken(request), async () => {
      const { repo } = address;
      const creates = path === "inception";
      if (repo !== undefined && repo !== address.repoKey && !(creates && isRepoId(repo)) && repo !== host.repoId) {
        return refuse("NotFound", "This host does not hold that repository");
      }
      if (!query.ok) return query;
      if (!body) return ok(input ? input(query.value, names) : query.value);
      const max = body === "bytes" ? budgets.maxBlobRequestBytes : budgets.maxJsonRequestBytes;
      const read = await host.bodies.read(request, max, body === "manifest");
      if (!read.ok) return read;
      release = () => read.value.held.release();
      const { bytes } = read.value;
      if (body === "bytes") return ok(new UploadedBlob(bytes, names["sha256"]));
      if (body === "manifest") return ok(new SubmittedBody(bytes, creates, creates && repo !== undefined && isRepoId(repo) ? repo : undefined));
      try {
        return ok(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
      } catch {
        return invalidRequest("The request body is JSON");
      }
    });
    if (!result.ok) return refusal(result);
    return respond(request, reply?.(result.value as never, query.ok ? query.value : {}, names, host.limits) ?? {}, result.value);
  } finally {
    release();
  }
}
