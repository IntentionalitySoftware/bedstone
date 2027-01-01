import {
  LIMITS,
  appendArtifact,
  base64UrlToBytes,
  blame,
  buildCheckpoint,
  bytesToBase64Url,
  changes,
  computeStateFingerprint,
  createSigner,
  detectKeyTypeSupport,
  diff,
  digestJson,
  encodeBundle,
  errorHttpStatus,
  evaluateStageGates,
  explainArtifact,
  isDigest,
  isRefName,
  logEntries,
  parseStrictJson,
  prefixCovers,
  resolveTree,
  sha256Hex,
  signManifest,
  stateAt,
  stateFingerprintAt,
  timeline,
  utf8Decode,
  verifyCandidate,
  verifyCheckpoint,
  type Artifact,
  type BedstoneError,
  type Checkpoint,
  type PlacedCheckpoint,
  type RepositoryState,
  type Result,
  type SoftwareKeyType,
  type Subject,
} from "@bedstone/core";
import type { KeyFile } from "../../src/index.js";

/**
 * A host with the HTTP interface of §21.1, written from the specification on top of core. It shares no
 * code with the CLI, so that a mistake in the CLI cannot hide behind the same mistake here.
 */

class Refusal extends Error {
  constructor(readonly error: BedstoneError) {
    super(error.message);
  }
}

function refuse(code: "InvalidManifest" | "NotFound" | "CursorStale" | "Unauthorized" | "BindingMismatch" | "RepositoryErased", message: string): never {
  throw new Refusal({ code, message } as BedstoneError);
}

function must<T>(result: Result<T>): T {
  if (!result.ok) throw new Refusal(result.error);
  return result.value;
}

/** The query parameters of one route. Every parameter must be known, single, and well-formed. */
class Parameters {
  constructor(
    private readonly params: URLSearchParams,
    allowed: readonly string[],
  ) {
    for (const name of params.keys()) {
      if (!allowed.includes(name)) refuse("InvalidManifest", `Unknown parameter ${name}`);
      if (params.getAll(name).length > 1) refuse("InvalidManifest", `Repeated parameter ${name}`);
    }
  }

  text(name: string): string | undefined {
    return this.params.get(name) ?? undefined;
  }

  required(name: string): string {
    return this.text(name) ?? refuse("InvalidManifest", `Missing parameter ${name}`);
  }

  integer(name: string, min = 0, max = Number.MAX_SAFE_INTEGER): number | undefined {
    const text = this.text(name);
    if (text === undefined) return undefined;
    const value = Number(text);
    return /^(0|[1-9][0-9]*)$/.test(text) && value >= min && value <= max ? value : refuse("InvalidManifest", `Bad ${name}`);
  }

  flag(name: string): boolean {
    const text = this.text(name) ?? "false";
    return text === "true" || text === "false" ? text === "true" : refuse("InvalidManifest", `Bad ${name}`);
  }

  subject(): Subject {
    const [ref, digest] = [this.text("ref"), this.text("digest")];
    if ((ref === undefined) === (digest === undefined)) refuse("InvalidManifest", "Pass one of ref and digest");
    if (ref !== undefined) return isRefName(ref) ? { ref } : refuse("InvalidManifest", "Bad ref");
    return isDigest(digest) ? { digest } : refuse("InvalidManifest", "Bad digest");
  }
}

function compact<T extends object>(value: T): T {
  return Object.fromEntries(Object.entries(value).filter(([, member]) => member !== undefined)) as T;
}

interface Repository {
  state: RepositoryState;
  lastSeq: number;
  readonly logId: string;
  readonly checkpoints: PlacedCheckpoint[];
}

export interface SeenRequest {
  readonly method: string;
  readonly url: URL;
  readonly authorization: string | null;
}

export interface TestHostOptions {
  readonly now: () => number;
  readonly token?: string;
  /** Signs a checkpoint after every artifact once the policy names this key. */
  readonly checkpointKey?: KeyFile;
  readonly search?: boolean;
  readonly logId?: string;
}

export class TestHost {
  readonly origin = "https://host.example";
  readonly requests: SeenRequest[] = [];
  /** Takes over a request when it returns something. */
  intercept: ((request: Request) => Response | undefined) | undefined;
  private readonly repositories = new Map<string, Repository>();
  private readonly erased = new Set<string>();
  private readonly blobs = new Map<string, Uint8Array>();

  constructor(private readonly options: TestHostOptions) {}

  url(alias = "demo"): string {
    return `${this.origin}/repos/${alias}`;
  }

  /** Stands in for the global `fetch`. */
  readonly fetch: typeof globalThis.fetch = (input, init) => this.handle(new Request(input as string, init));

  paths(): readonly string[] {
    return this.requests.map(({ method, url }) => `${method} ${url.pathname}`);
  }

  /** Makes the next request start from here. */
  forget(): void {
    this.requests.length = 0;
  }

  dropBlob(sha256: string): void {
    this.blobs.delete(sha256);
  }

  async handle(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const authorization = request.headers.get("authorization");
    this.requests.push({ method: request.method, url, authorization });
    const intercepted = this.intercept?.(request);
    if (intercepted) return intercepted;
    try {
      const { token } = this.options;
      if (url.pathname !== "/health" && token !== undefined && authorization !== `Bearer ${token}`) {
        refuse("Unauthorized", "The access token is not valid here");
      }
      const answer = await this.route(request, url);
      return answer instanceof Response ? answer : Response.json({ ok: true, value: answer });
    } catch (cause) {
      if (!(cause instanceof Refusal)) throw cause;
      return Response.json({ ok: false, error: cause.error }, { status: errorHttpStatus(cause.error.code) });
    }
  }

  private async route(request: Request, url: URL): Promise<unknown> {
    const parameters = (...allowed: string[]): Parameters => new Parameters(url.searchParams, allowed);
    if (request.method === "GET" && url.pathname === "/health") {
      parameters();
      return { status: "ok", protocolVersion: "0.3", crypto: { keyTypes: await detectKeyTypeSupport() } };
    }
    if (request.method === "GET" && url.pathname === "/repos") return this.listRepositories(parameters("afterRepoId", "limit"));
    const [, name, path] = /^\/repos\/([^/]+)(\/.*)$/.exec(url.pathname) ?? refuse("NotFound", "No such route");
    const alias = decodeURIComponent(name!);
    if (request.method === "POST" && path === "/inception") return this.create(alias, await request.json());
    if (this.erased.has(alias)) refuse("RepositoryErased", "This repository was erased");
    // The blobs of an inception artifact arrive before the repository exists.
    if (request.method === "PUT" && path === "/blobs") {
      const bytes = new Uint8Array(await request.arrayBuffer());
      const sha256 = await sha256Hex(bytes);
      this.blobs.set(sha256, bytes);
      return { sha256, size: bytes.length };
    }
    const repository = this.repositories.get(alias) ?? refuse("NotFound", "No such repository");
    if (request.method === "POST" && path === "/artifacts") return this.accept(repository, await request.text());
    if (request.method === "POST" && path === "/erase") {
      const { repoId } = (await request.json()) as { repoId: string };
      if (repoId !== repository.state.repoId) refuse("BindingMismatch", "That is another repository");
      this.repositories.delete(alias);
      this.erased.add(alias);
      return { repoId, erasedAt: this.options.now() };
    }
    if (request.method !== "GET") refuse("NotFound", "No such route");
    return this.read(repository, path!, parameters);
  }

  private listRepositories(query: Parameters): unknown {
    const after = query.text("afterRepoId") ?? "";
    const limit = query.integer("limit", 1, 1000) ?? 100;
    const all = [...this.repositories]
      .map(([alias, { state, lastSeq }]) => ({ repoId: state.repoId, alias, stateFingerprint: computeStateFingerprint(state).stateFingerprint, lastSeq }))
      .filter(({ repoId }) => repoId > after)
      .sort((a, b) => (a.repoId < b.repoId ? -1 : 1));
    const repos = all.slice(0, limit);
    return { repos, ...(all.length > limit ? { nextAfterRepoId: repos.at(-1)!.repoId } : {}) };
  }

  private async create(alias: string, artifact: object): Promise<unknown> {
    if (this.erased.has(alias)) refuse("RepositoryErased", "This repository was erased");
    if (this.repositories.has(alias)) refuse("BindingMismatch", "The repository exists");
    const verified = must(await verifyCandidate(undefined, artifact, { nowMs: this.options.now() }));
    const state = await appendArtifact(undefined, verified, 1);
    this.repositories.set(alias, { state, lastSeq: 1, logId: this.options.logId ?? "ab".repeat(16), checkpoints: [] });
    return { digest: verified.digest, seq: 1, repoId: state.repoId };
  }

  private async accept(repository: Repository, body: string): Promise<unknown> {
    const { state } = repository;
    const artifact = must(parseStrictJson(body)) as object;
    const verified = must(await verifyCandidate(state, artifact, { nowMs: this.options.now(), blobs: this.blobs }));
    const seq = (repository.lastSeq += 1);
    await appendArtifact(state, verified, seq);
    await this.attest(repository);
    return { digest: verified.digest, seq };
  }

  private async attest({ state, lastSeq, checkpoints }: Repository): Promise<void> {
    const key = this.options.checkpointKey;
    if (!key || !state.activePolicy.checkpointPolicy?.keyIds.includes(key.id)) return;
    const last = checkpoints.at(-1)?.checkpoint;
    const previous = last && { checkpointVersion: last.checkpointVersion, checkpointDigest: await digestOf(last) };
    const unsigned = must(buildCheckpoint(state, { signedAt: this.options.now(), signers: [{ keyId: key.id }], ...(previous ? { previous } : {}) }));
    const signed = must(await signManifest(unsigned, [await signerOf(key)]));
    checkpoints.push({ atSeq: lastSeq, checkpoint: signed.artifact as Checkpoint });
  }

  private async read(repository: Repository, path: string, parameters: (...allowed: string[]) => Parameters): Promise<unknown> {
    const { state, lastSeq, logId, checkpoints } = repository;
    const { blobs } = this;
    const gates = /^\/stages\/([0-9a-f]{64})\/gates$/.exec(path);
    if (gates) return must(evaluateStageGates(state, gates[1]!, parameters("asOfMs").integer("asOfMs") ?? this.options.now()));
    const artifact = /^\/artifacts\/([^/]+)$/.exec(path);
    if (artifact) {
      parameters();
      const entry = state.getEntry(artifact[1]!) ?? refuse("NotFound", "No such artifact");
      return { seq: entry.seq, digest: entry.digest, manifest: entry.artifact };
    }
    const blob = /^\/blobs\/([^/]+)$/.exec(path);
    if (blob) {
      const bytes = blobs.get(blob[1]!) ?? refuse("NotFound", "No such blob");
      return new Response(bytes as BodyInit, { headers: { "content-type": "application/octet-stream" } });
    }
    switch (path) {
      case "/refs":
        parameters();
        return { activePolicyDigest: state.activePolicyDigest, refs: refsOf(state) };
      case "/files":
        return this.files(state, parameters("ref", "digest", "prefix", "inline", "limit", "cursor"));
      case "/log": {
        const query = parameters("ref", "start", "end");
        return must(logEntries(state, query.required("ref"), query.integer("start") ?? NaN, query.integer("end") ?? NaN));
      }
      case "/fingerprint": {
        const atSeq = parameters("atSeq").integer("atSeq", 1) ?? lastSeq;
        if (atSeq > lastSeq) refuse("CursorStale", "Past the end of the log");
        return { fingerprint: must(stateFingerprintAt(state, atSeq)), logId, atSeq };
      }
      case "/stages":
        return this.stages(state, parameters("targetRef", "authorKeyId", "delegation", "status", "asOfMs", "afterSeq", "limit", "includeManifest"));
      case "/timeline": {
        const query = parameters("ref", "kind", "topic", "series", "authorKeyId", "targetDigest", "externalTarget", "sinceSeq", "beforeSeq", "order", "limit");
        const [repoId, digest] = query.text("externalTarget")?.split("/") ?? [];
        return must(
          timeline(
            state,
            compact({
              ref: query.text("ref"),
              kind: query.text("kind"),
              topic: query.text("topic"),
              series: query.text("series"),
              authorKeyId: query.text("authorKeyId"),
              targetDigest: query.text("targetDigest"),
              externalTarget: repoId !== undefined ? compact({ repoId, digest }) : undefined,
              sinceSeq: query.integer("sinceSeq"),
              beforeSeq: query.integer("beforeSeq"),
              order: query.text("order"),
              limit: query.integer("limit"),
            }) as never,
          ),
        );
      }
      case "/diff": {
        const query = parameters("from", "to", "content", "maxEntries", "maxChanges", "maxJsonBytes", "maxTextPatchBytes");
        const [from, to] = [query.required("from"), query.required("to")];
        if (!query.flag("content")) return must(diff(state, from, to, compact({ maxEntries: query.integer("maxEntries") }) as never));
        const bounds = compact({
          maxChanges: query.integer("maxChanges"),
          maxJsonBytes: query.integer("maxJsonBytes"),
          maxTextPatchBytes: query.integer("maxTextPatchBytes"),
        }) as never;
        return must(await changes(state, from, to, { bounds, blobs }));
      }
      case "/blame": {
        const query = parameters("ref", "digest", "path", "start", "end");
        const wanted = query.text("path") ?? { start: query.integer("start") ?? NaN, end: query.integer("end") ?? NaN };
        return must(blame(state, query.subject(), wanted));
      }
      case "/explain": {
        const query = parameters("ref", "digest", "asOfMs");
        const asOfMs = query.integer("asOfMs") ?? this.options.now();
        const checkpoint = await this.verifiedCheckpoint(repository);
        return must(await explainArtifact({ state, subject: query.subject(), asOfMs, source: "remote", blobs, ...checkpoint }));
      }
      case "/search": {
        const query = parameters("q", "ref", "digest", "pathPrefix", "kinds", "limit", "cursor");
        if (!this.options.search) refuse("NotFound", "This host has no search");
        const hit = { kind: "file", path: "found.txt", sha256: "1".repeat(64), snippet: query.required("q") };
        return { digest: state.getRef("main")!.head, hits: [hit], partial: false };
      }
      case "/bundle":
        return this.bundle(repository, parameters("sinceSeq", "logId", "baseStateFingerprint", "checkpointsAfter", "blobs"));
      case "/checkpoint": {
        parameters();
        const latest = checkpoints.at(-1) ?? refuse("NotFound", "No checkpoint");
        return serve(latest);
      }
      case "/checkpoints": {
        const query = parameters("afterVersion", "limit");
        const after = query.integer("afterVersion") ?? refuse("InvalidManifest", "Missing afterVersion");
        const later = checkpoints.filter(({ checkpoint }) => checkpoint.checkpointVersion > after);
        const page = later.slice(0, query.integer("limit", 1, 1000) ?? 100);
        const more = later.length > page.length ? { nextAfterVersion: page.at(-1)!.checkpoint.checkpointVersion } : {};
        return { checkpoints: await Promise.all(page.map(serve)), ...more };
      }
      case "/resources":
        parameters();
        return {
          protocolVersion: "0.3",
          crypto: { keyTypes: await detectKeyTypeSupport() },
          capabilities: { search: this.options.search === true, tokens: false, multiRepo: true, edgeBlobCache: false },
          budgets: { maxManifestBytes: LIMITS.manifestBytes },
          usage: { storageBytes: 0, openStages: 0, pendingOutboxEvents: 0, capacityBand: "normal" },
        };
      case "/telemetry":
        parameters();
        return { windowSeconds: 60, windows: [] };
      default:
        return refuse("NotFound", "No such route");
    }
  }

  private async files(state: RepositoryState, query: Parameters): Promise<unknown> {
    const subject = query.subject();
    const inline = query.integer("inline", 1, 1_048_576);
    const limit = query.integer("limit", 1, inline === undefined ? 1000 : 256) ?? 256;
    const digest = "digest" in subject ? subject.digest : (state.getRef(subject.ref)?.head ?? refuse("NotFound", "The ref has no head"));
    const tree = must(resolveTree(state, digest));
    const prefix = query.text("prefix");
    const cursor = query.text("cursor");
    let after = "";
    if (cursor !== undefined) {
      const decoded = must(utf8Decode(must(base64UrlToBytes(cursor))));
      const at = decoded.indexOf(":");
      if (decoded.slice(0, at) !== digest) refuse("CursorStale", "The ref has moved");
      after = decoded.slice(at + 1);
    }
    const paths = Object.keys(tree)
      .sort()
      .filter((path) => path > after && (prefix === undefined || prefixCovers(prefix, path)));
    const files = paths.slice(0, limit).map((path) => {
      const entry = tree[path]!;
      if (inline === undefined || entry.size > inline) return { path, ...entry };
      const bytes = this.blobs.get(entry.sha256);
      if (!bytes) throw new Refusal({ code: "BlobUnavailable", message: "Missing blob", sha256: entry.sha256 });
      return { path, ...entry, bytes: bytesToBase64Url(bytes) };
    });
    return {
      digest,
      ...("ref" in subject ? { ref: subject.ref } : {}),
      treeDigest: must(await digestJson(tree)),
      files,
      ...(paths.length > limit ? { nextCursor: bytesToBase64Url(new TextEncoder().encode(`${digest}:${files.at(-1)!.path}`)) } : {}),
    };
  }

  private async stages(state: RepositoryState, query: Parameters): Promise<unknown> {
    const asOfMs = query.integer("asOfMs") ?? this.options.now();
    const limit = query.integer("limit", 1, 1000) ?? 100;
    const found: { seq: number }[] = [];
    for (const { digest, seq, artifact } of state.log) {
      if (artifact.kind !== "stage" || state.stages.get(digest)!.promotedBy !== undefined) continue;
      const { subject, status, durable } = must(await explainArtifact({ state, subject: { digest }, asOfMs, source: "remote" }));
      const { authorKeyIds, delegation } = subject;
      const wanted: readonly (readonly [string, (value: string) => boolean])[] = [
        ["targetRef", (value) => artifact.targetRef === value],
        ["authorKeyId", (value) => authorKeyIds.includes(value)],
        ["delegation", (value) => delegation?.delegationDigest === value],
        ["status", (value) => status === value],
        ["afterSeq", (value) => seq > Number(value)],
      ];
      if (!wanted.every(([name, accepts]) => query.text(name) === undefined || accepts(query.text(name)!))) continue;
      const { signedAt, targetRef, refMode, baseCommit, summary, stageId, ttlMs, sourceStages } = artifact;
      const { claims: _, ...attribution } = delegation ?? {};
      found.push(
        compact({
          digest,
          seq,
          signedAt,
          targetRef,
          refMode,
          baseCommit,
          treeDigest: artifact.refMode === "tree" ? artifact.treeDigest : undefined,
          entriesDigest: artifact.refMode === "log" ? artifact.entriesDigest : undefined,
          summary,
          stageId,
          ttlMs,
          sourceStages,
          authorKeyIds,
          delegation: delegation ? attribution : undefined,
          durable,
          status,
          manifest: query.flag("includeManifest") ? artifact : undefined,
        }),
      );
    }
    const stages = found.slice(0, limit);
    return { asOfMs, stages, ...(found.length > limit ? { nextAfterSeq: stages.at(-1)!.seq } : {}) };
  }

  private async bundle({ state, logId, lastSeq, checkpoints }: Repository, query: Parameters): Promise<Response> {
    const sinceSeq = query.integer("sinceSeq") ?? 0;
    const baseStateFingerprint = query.text("baseStateFingerprint");
    if (sinceSeq > 0) {
      const matches = query.text("logId") === logId && sinceSeq <= lastSeq;
      if (!matches || must(stateFingerprintAt(state, sinceSeq)).stateFingerprint !== baseStateFingerprint) {
        refuse("CursorStale", "The delta does not continue from this log");
      }
    }
    const after = query.integer("checkpointsAfter");
    const offered = after === undefined ? checkpoints.slice(-1) : checkpoints.filter(({ checkpoint }) => checkpoint.checkpointVersion > after);
    const mode = query.text("blobs") ?? "all";
    if (mode !== "all" && mode !== "none") refuse("InvalidManifest", "Bad blobs");
    const text = must(
      await encodeBundle(state, {
        logId,
        toSeq: lastSeq,
        ...(sinceSeq > 0 ? { sinceSeq, baseStateFingerprint: baseStateFingerprint! } : {}),
        blobs: mode === "none" ? "none" : this.blobs,
        checkpoints: offered,
      }),
    );
    return new Response(text, { headers: { "content-type": "application/x-ndjson" } });
  }

  private async verifiedCheckpoint({ state, checkpoints }: Repository): Promise<object> {
    const latest = checkpoints.at(-1);
    if (!latest) return {};
    const described = (await stateAt(state, latest.atSeq))!;
    const { checkpointDigest: digest, checkpointVersion: version } = must(await verifyCheckpoint(described, latest.checkpoint));
    return { checkpoint: { status: "verified", digest, version, pinned: false } };
  }
}

function refsOf(state: RepositoryState): readonly object[] {
  return [...state.refs.keys()].sort().map((ref) => ({ ref, ...state.refs.get(ref)! }));
}

async function digestOf({ signatures: _, ...signed }: Checkpoint): Promise<string> {
  return must(await digestJson(signed));
}

async function serve({ atSeq, checkpoint }: PlacedCheckpoint): Promise<object> {
  return { checkpoint, digest: await digestOf(checkpoint), atSeq };
}

const IMPORT: Readonly<Record<SoftwareKeyType, AlgorithmIdentifier | EcKeyImportParams>> = {
  "ml-dsa-65": { name: "ML-DSA-65" },
  "ecdsa-p384": { name: "ECDSA", namedCurve: "P-384" },
  "ecdsa-p256": { name: "ECDSA", namedCurve: "P-256" },
  ed25519: { name: "Ed25519" },
};

/** A signer for a key file, for tests that sign without the CLI. */
export async function signerOf(key: KeyFile): Promise<ReturnType<typeof createSigner>> {
  const load = async ({ type, privateKey }: { type: SoftwareKeyType; privateKey: string }): Promise<CryptoKey> =>
    crypto.subtle.importKey("pkcs8", must(base64UrlToBytes(privateKey)) as BufferSource, IMPORT[type], false, ["sign"]);
  const companion = key.companion ? { privateKey: await load(key.companion) } : undefined;
  return createSigner({ type: key.type, privateKey: await load(key) }, companion);
}

export type { Artifact };
