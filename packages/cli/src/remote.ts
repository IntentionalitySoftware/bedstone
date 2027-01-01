import {
  ERROR_CODES,
  LIMITS,
  err,
  isDigest,
  ok,
  parseStrictJson,
  sha256Hex,
  utf8Decode,
  utf8Encode,
  type BedstoneError,
  type BlobSource,
  type JsonValue,
} from "@bedstone/core";
import type { CliIo } from "./context.js";
import { Failed, fail, reasonOf, type CliResult, type Failure } from "./result.js";
import { isAnswerTo } from "./shapes.js";

export interface RemoteConfig {
  readonly url: string;
  readonly token?: string;
  /** The longest wait for an answer, which includes sending the request and so the upload of a blob, and then for each further part of it. */
  readonly timeoutMs?: number;
  /** The most bytes one answer may have. */
  readonly maxResponseBytes?: number;
}

/** Above the 30 s for which a host lets a request wait for a slot (§21.6), so that its `RateLimited` arrives before the CLI gives up. */
export const DEFAULT_TIMEOUT_MS = 45_000;
/** Above what a host holds in memory for one answer by default (§21.6), and above its largest blob. */
const MAX_ANSWER_BYTES = 67_108_864;
const MAX_BUNDLE_BYTES = 1_073_741_824;

export type Query = Readonly<Record<string, string | number | boolean | undefined>>;

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
const UPLOAD_CONCURRENCY = 6;
const UPLOAD_ATTEMPTS = 3;
const UPLOAD_BACKOFF_MS = 50;

export interface RemoteEndpoint {
  /** Full request URL. It can carry secrets from the base URL, so never print it. */
  readonly url: string;
  /** The same URL without its query string or path tokens, for messages. */
  readonly label: string;
}

/** Matches the token in a path segment such as `<actor id>@<token>`, the form some gateways use. */
const PATH_TOKEN = /(?<=[^/]@)[^/]+/g;
const REDACTED = "[redacted]";

/**
 * Builds the URL of one endpoint under a remote base URL. Query parameters of the base URL are kept
 * as written, except those that the endpoint sets itself.
 */
export function resolveRemoteEndpoint(baseUrl: string, path: string, query: Query = {}): CliResult<RemoteEndpoint> {
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    return fail("Invalid remote URL (expected an absolute URL such as https://example.com/repos/my-repo)");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return fail(`Unsupported remote URL scheme "${url.protocol}" (only https:// and loopback http:// are allowed)`);
  }
  if (url.protocol === "http:" && !LOOPBACK_HOSTS.has(url.hostname.toLowerCase())) {
    return fail(
      `Remote URL for host "${url.host}" must use https:// (http:// is permitted only for loopback hosts localhost, 127.0.0.1, or [::1])`,
    );
  }
  if (url.username !== "" || url.password !== "") return fail("Remote URL must not contain embedded credentials");
  if (baseUrl.includes("#")) return fail("Remote URL must not contain a fragment (#...)");

  const own = Object.entries(query).flatMap(([name, value]) => (value === undefined ? [] : [[name, String(value)]]));
  const ownNames = new Set(own.map(([name]) => name));
  url.pathname = `${url.pathname.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
  const kept = url.search
    .slice(1)
    .split("&")
    .filter((pair) => {
      const [name] = [...new URLSearchParams(pair).keys()];
      return name !== undefined && !ownNames.has(name);
    });
  const added = new URLSearchParams(own).toString();
  url.search = [...kept, ...(added ? [added] : [])].join("&");
  return ok({ url: url.toString(), label: `${url.origin}${url.pathname.replace(PATH_TOKEN, REDACTED)}` });
}

/** The base URL of the host that serves a repository at `/repos/{repo}` (§21.9). Other URLs are unchanged. */
export function hostBaseUrl(baseUrl: string): string {
  return baseUrl.replace(/\/repos\/[^/?#]+\/*(?=$|[?#])/, "");
}

/**
 * Lists every form in which a secret of the configuration can show up in text that a server or
 * `fetch` produced, because either can echo the request. Short values are removed only as
 * `name=value`, so that a value like `dev` does not blank out ordinary words.
 */
function secretsOf({ url, token }: RemoteConfig): readonly (readonly [string, string])[] {
  const { search, searchParams, pathname } = new URL(url);
  const replacements = new Map<string, string>();
  const add = (name: string, secret: string): void => {
    if (secret === "") return;
    replacements.set(`${name}=${secret}`, `${name}=${REDACTED}`);
    if (secret.length >= 8) replacements.set(secret, REDACTED);
  };
  for (const [name, secret] of searchParams) {
    add(name, secret);
    add(name, encodeURIComponent(secret));
  }
  for (const pair of search.slice(1).split("&")) {
    const at = pair.indexOf("=");
    if (at !== -1) add(pair.slice(0, at), pair.slice(at + 1));
  }
  for (const [secret] of pathname.matchAll(PATH_TOKEN)) {
    replacements.set(`@${secret}`, `@${REDACTED}`);
    if (secret.length >= 8) replacements.set(secret, REDACTED);
  }
  if (token) {
    replacements.set(`Bearer ${token}`, `Bearer ${REDACTED}`);
    if (token.length >= 8) replacements.set(token, REDACTED);
  }
  return [...replacements].sort(([a], [b]) => b.length - a.length);
}

function isObject(value: unknown): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Percent-encodes a tree path and keeps the slashes between its segments (§21.1). */
export function encodePath(path: string): string {
  return path.split("/").map(encodeURIComponent).join("/");
}

/** Bounds how long each step of one request may take, and ends the request when a step takes longer. */
class Patience {
  private readonly controller = new AbortController();

  constructor(private readonly timeoutMs: number) {}

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  async wait<T>(step: Promise<T>): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const reason = new Error(`nothing arrived for ${this.timeoutMs} ms (--timeout-ms)`);
        reject(reason);
        this.controller.abort(reason);
      }, this.timeoutMs);
    });
    try {
      return await Promise.race([step, late]);
    } finally {
      clearTimeout(timer);
    }
  }
}

/** The HTTP interface of a host (§21.1), under the base URL of one repository. */
export class RemoteHost {
  /** Blobs are fetched one at a time, when something reads them. */
  readonly blobs: BlobSource = { get: (sha256) => this.fetchBlob(sha256) };
  private readonly secrets: readonly (readonly [string, string])[];

  private constructor(
    private readonly config: RemoteConfig,
    private readonly io: CliIo,
  ) {
    this.secrets = secretsOf(config);
  }

  static open(config: RemoteConfig, io: CliIo): CliResult<RemoteHost> {
    const base = resolveRemoteEndpoint(config.url, "/");
    if (!base.ok) return base;
    if (config.token !== undefined && /[\r\n]/.test(config.token)) {
      return fail("Remote bearer token must not contain CR or LF characters");
    }
    return ok(new RemoteHost(config, io));
  }

  /** The value of a JSON route. */
  async get(path: string, query: Query = {}): Promise<CliResult<JsonValue>> {
    const sent = await this.send("GET", path, query);
    if (!sent.ok) return sent;
    const value = await this.readEnvelope("GET", sent.value);
    return !value.ok || isAnswerTo(path, value.value) ? value : unexpectedAnswer("GET", sent.value.label);
  }

  async post(path: string, body: string): Promise<CliResult<JsonValue>> {
    const sent = await this.send("POST", path, {}, { body, type: "application/json" });
    const answer = sent.ok ? await this.readEnvelope("POST", sent.value) : sent;
    if (answer.ok || answer.error.code !== "CliError") return answer;
    return err({ ...answer.error, outcome: "unknown" });
  }

  /** The body of a route that does not answer with JSON. */
  async getBytes(path: string, query: Query = {}): Promise<CliResult<Uint8Array>> {
    const sent = await this.send("GET", path, query);
    if (!sent.ok) return sent;
    const { response } = sent.value;
    const bytes = await this.readBody(sent.value, path === "/bundle" ? MAX_BUNDLE_BYTES : MAX_ANSWER_BYTES);
    return bytes.ok && !response.ok ? this.refusal("GET", sent.value, bytes.value) : bytes;
  }

  /** Uploads blobs a few at a time and stops at the first failure. */
  async putBlobs(blobs: ReadonlyMap<string, Uint8Array>): Promise<CliResult<void>> {
    const queue = [...blobs];
    let failure: { readonly ok: false; readonly error: Failure } | undefined;
    const work = async (): Promise<void> => {
      for (let next = queue.shift(); next && !failure; next = queue.shift()) {
        const put = await this.putBlob(next[1]);
        if (!put.ok) failure ??= put;
      }
    };
    await Promise.all(Array.from({ length: UPLOAD_CONCURRENCY }, work));
    return failure ?? ok(undefined);
  }

  /** A blob is named by its content, so an upload that may have arrived can be repeated. */
  private async putBlob(bytes: Uint8Array): Promise<CliResult<void>> {
    for (let attempt = 1; ; attempt++) {
      const sent = await this.send("PUT", "/blobs", {}, { body: bytes as BodyInit, type: "application/octet-stream" });
      const status = sent.ok ? sent.value.response.status : 0;
      const transient = status === 0 || status === 408 || status === 429 || status >= 500;
      if (transient && attempt < UPLOAD_ATTEMPTS) {
        if (sent.ok) void sent.value.response.body?.cancel().catch(() => undefined);
        await new Promise((resolve) => setTimeout(resolve, UPLOAD_BACKOFF_MS * attempt));
        continue;
      }
      if (!sent.ok) return sent;
      const stored = await this.readEnvelope("PUT", sent.value);
      return stored.ok ? ok(undefined) : stored;
    }
  }

  private async fetchBlob(sha256: string): Promise<Uint8Array | undefined> {
    if (!isDigest(sha256)) return undefined;
    const blob = await this.getBytes(`/blobs/${sha256}`);
    if (!blob.ok) {
      if (blob.error.code === "NotFound" || blob.error.code === "BlobUnavailable") return undefined;
      throw new Failed(blob.error);
    }
    if ((await sha256Hex(blob.value)) !== sha256) {
      throw new Failed({ code: "DigestMismatch", message: `The host sent other bytes for blob ${sha256}` });
    }
    return blob.value;
  }

  private async send(
    method: "GET" | "POST" | "PUT",
    path: string,
    query: Query,
    payload?: { readonly body: BodyInit; readonly type: string },
  ): Promise<CliResult<Sent>> {
    const endpoint = resolveRemoteEndpoint(this.config.url, path, query);
    if (!endpoint.ok) return endpoint;
    const { url, label } = endpoint.value;
    const headers: Record<string, string> = {};
    if (this.config.token) headers["Authorization"] = `Bearer ${this.config.token}`;
    if (payload) headers["Content-Type"] = payload.type;
    const patience = new Patience(this.config.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    try {
      const response = await patience.wait(
        this.io.fetch(url, { method, headers, redirect: "manual", signal: patience.signal, ...(payload ? { body: payload.body } : {}) }),
      );
      if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
        void response.body?.cancel().catch(() => undefined);
        return fail(`"${label}" redirects elsewhere (HTTP ${response.status}). Redirects are not followed: pass the address of the host itself to --remote.`);
      }
      return ok({ response, label, patience });
    } catch (cause) {
      return fail(`Failed to reach the remote endpoint "${label}": ${this.redact(reasonOf(cause))}`);
    }
  }

  private async readBody({ response, label, patience }: Sent, defaultMax: number): Promise<CliResult<Uint8Array>> {
    const max = this.config.maxResponseBytes ?? defaultMax;
    const reader = response.body?.getReader();
    if (!reader) return ok(new Uint8Array());
    const tooLarge = (): { readonly ok: false; readonly error: Failure } => {
      void reader.cancel().catch(() => undefined);
      return fail(`The response of "${label}" has more than ${max} bytes. Raise --max-response-bytes if you expect that.`);
    };
    if (Number(response.headers.get("content-length") ?? 0) > max) return tooLarge();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (let part = await patience.wait(reader.read()); !part.done; part = await patience.wait(reader.read())) {
        total += part.value.length;
        if (total > max) return tooLarge();
        chunks.push(part.value);
      }
    } catch (cause) {
      return fail(`The response of "${label}" ended early: ${this.redact(reasonOf(cause))}`);
    }
    const body = new Uint8Array(total);
    let at = 0;
    for (const chunk of chunks) {
      body.set(chunk, at);
      at += chunk.length;
    }
    return ok(body);
  }

  private async readEnvelope(method: string, sent: Sent): Promise<CliResult<JsonValue>> {
    const { response } = sent;
    const body = await this.readBody(sent, MAX_ANSWER_BYTES);
    if (!body.ok) return body;
    const envelope = parseBody(body.value);
    if (response.ok && isObject(envelope) && envelope["ok"] === true && "value" in envelope) {
      return ok(envelope["value"] as JsonValue);
    }
    return this.refusal(method, sent, body.value);
  }

  /** The error a host answered with, or a description of an answer that is not one. */
  private refusal(method: string, { response, label }: Sent, body: Uint8Array): { readonly ok: false; readonly error: Failure } {
    const envelope = parseBody(body);
    const error = isObject(envelope) ? envelope["error"] : undefined;
    if (isObject(error) && typeof error["message"] === "string" && Object.hasOwn(ERROR_CODES, String(error["code"]))) {
      return err(this.redact(error) as unknown as BedstoneError);
    }
    return response.ok
      ? unexpectedAnswer(method, label)
      : fail(`Remote ${method} ${label} failed with HTTP ${response.status}`);
  }

  private redact<T>(value: T): T {
    const visit = (node: unknown): unknown => {
      if (typeof node === "string") return this.secrets.reduce((text, [from, to]) => text.replaceAll(from, () => to), node);
      if (Array.isArray(node)) return node.map(visit);
      return isObject(node) ? Object.fromEntries(Object.entries(node).map(([name, member]) => [name, visit(member)])) : node;
    };
    return visit(value) as T;
  }
}

interface Sent {
  readonly response: Response;
  readonly label: string;
  readonly patience: Patience;
}

function unexpectedAnswer(method: string, label: string): { readonly ok: false; readonly error: Failure } {
  return fail(`Unexpected response from ${method} ${label}`);
}

function parseBody(body: Uint8Array): unknown {
  const text = utf8Decode(body);
  const parsed = text.ok ? parseStrictJson(text.value) : text;
  return parsed.ok ? parsed.value : undefined;
}

/** A host refuses a larger artifact whatever its budgets are, so it is not worth sending. */
export function fitsManifestLimit(canonical: string): boolean {
  return utf8Encode(canonical).length <= LIMITS.manifestBytes;
}
