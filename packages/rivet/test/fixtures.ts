import * as core from "@bedstone/core";
import { mkdtempSync } from "node:fs";
import { rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actor, setup } from "rivetkit";
import { setupTest } from "rivetkit/test";
import { afterAll, afterEach, expect, type TestContext } from "vitest";
// @ts-expect-error The kit is plain JavaScript, shared with the conformance generator.
import { createKit } from "../../core/scripts/kit.mjs";
import {
  createBedstoneActor,
  createToken,
  MemoryBlobStore,
  type BedstoneActorOptions,
  type BedstoneBlobStore,
  type TokenClaims,
  type TokenScope,
} from "../src/index.js";

export { core };
export const kit = createKit(core);

function listen(port: number): Promise<{ readonly port: number; close(): Promise<void> } | null> {
  return new Promise((resolve) => {
    const server = createServer();
    server.once("error", () => resolve(null));
    server.listen(port, "127.0.0.1", () =>
      resolve({
        port: (server.address() as { port: number }).port,
        close: () => new Promise((closed) => server.close(() => closed())),
      }),
    );
  });
}

/** The engine listens on the port it is given and on the one after it. */
async function findEnginePort(): Promise<number> {
  for (let attempt = 0; attempt < 100; attempt++) {
    const first = await listen(0);
    const second = first === null || first.port === 65_535 ? null : await listen(first.port + 1);
    await first?.close();
    await second?.close();
    if (first !== null && second !== null) return first.port;
  }
  throw new Error("no two neighbouring free ports for the Rivet engine");
}

// Every test file runs in its own process, so each gets its own engine and can run next to any other.
process.env["RIVET_RUN_ENGINE_PORT"] = String(await findEnginePort());
const storagePath = mkdtempSync(join(tmpdir(), "bedstone-rivet-"));
process.env["RIVETKIT_STORAGE_PATH"] = storagePath;
// One file leaves over 100 MB behind, and the engine will not start with less than 4 GiB free.
afterAll(() => rm(storagePath, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

const registries = new Set<{ shutdown(): unknown }>();
// Otherwise a registry keeps serving, and the engine may place a later test's actor on it.
afterEach(async () => {
  for (const registry of registries) await registry.shutdown();
  registries.clear();
});

export const HMAC_SECRET = "bedstone-rivet-test-hmac-secret-0123456789";
export const MINUTE_MS = 60_000;
export const HOUR_MS = 60 * MINUTE_MS;
export const DAY_MS = 24 * HOUR_MS;

export type Harness = Awaited<ReturnType<typeof startHarness>>;
export type Repo = Awaited<ReturnType<typeof createRepo>>;
/** A log under construction, as `packages/core/scripts/kit.mjs` builds it. */
export type Log = any;

export const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export async function waitFor(what: string, check: () => boolean | Promise<boolean>): Promise<void> {
  for (let i = 0; i < 600; i++) {
    if (await check()) return;
    await sleep(25);
  }
  throw new Error(`timed out waiting for ${what}`);
}

export function must<T>(result: core.Result<T>): T {
  if (!result.ok) throw new Error(`expected ok, got ${JSON.stringify(result.error)}`);
  return result.value;
}

/** The error code of a result, or "ok". */
export const codeOf = (result: core.Result<unknown>): string => (result.ok ? "ok" : result.error.code);

export function refusal(result: core.Result<unknown>): core.BedstoneError {
  if (result.ok) throw new Error(`expected a refusal, got ${JSON.stringify(result.value)}`);
  return result.error;
}

/** Starts the real engine with one Bedstone actor. `execSql` is added for tests only, to look at tables and to corrupt them. */
export async function startHarness(
  t: TestContext,
  options: Partial<BedstoneActorOptions> = {},
  extraActions: Record<string, (c: any, ...args: any[]) => unknown> = {},
) {
  // Logs of the kit start at a fixed time. The host's clock starts shortly after that, and only tests move it.
  const clock = { at: Date.now(), now: () => clock.at, advance: (ms: number) => void (clock.at += ms) };
  const definition = createBedstoneActor({ tokens: { hmacSecret: HMAC_SECRET }, now: clock.now, ...options });
  const { config } = definition;
  const bedstone = actor({
    ...(config as object),
    actions: {
      ...config.actions,
      execSql: (c: { db: { execute(q: string, ...b: unknown[]): Promise<unknown[]> } }, query: string, ...bindings: unknown[]) =>
        c.db.execute(query, ...bindings),
      ...extraActions,
    },
  } as unknown as typeof config) as typeof definition;
  const registry = setup({ use: { bedstone }, maxIncomingMessageSize: 64 * 1024 * 1024, maxOutgoingMessageSize: 64 * 1024 * 1024 });
  registries.add(registry);
  const { client } = await setupTest(t, registry);
  return { client, clock, registry };
}

export async function mint(claims: Partial<TokenClaims> & { readonly scopes: readonly TokenScope[] }, nowMs: number, ttlMs = DAY_MS) {
  return must(await createToken({ subject: "test", issuedAt: nowMs, ttlMs, ...claims }, { hmacSecret: HMAC_SECRET }));
}

/** One key for each job. Ed25519 keeps fixtures small; the key types have tests of their own. */
export const CAST = {
  founder: ["promoter", "steward"],
  deputy: ["promoter", "steward"],
  builder: ["contributor", "stage"],
  reviewer: { roles: ["approver"], approvalScopes: ["security", "legal"] },
  auditor: ["observer"],
  witness: [],
};

export const ALL_SCOPES = ["read", "stage", "approve", "record", "promote"] as const;

/** Creates a repository. `log` holds what was submitted, and builds what comes next. */
export async function createRepo(harness: Harness, policy: Record<string, any> = {}) {
  const key = `repo-${crypto.randomUUID()}`;
  const { keys = {}, ...rest } = policy;
  const log: Log = await kit.start({ keys: { ...CAST, ...keys }, files: { "README.md": `# ${key}\n` }, ...rest }, { at: harness.clock.now() - 1000 });
  const nowMs = harness.clock.now();
  const token = await mint({ repoKey: key, scopes: ALL_SCOPES }, nowMs);
  const handle = (as: string | undefined = token) =>
    harness.client.bedstone.getOrCreate([key], { params: as === undefined ? {} : { token: as } });
  const repo = {
    key,
    log,
    token,
    clock: harness.clock,
    repoId: log.repoId as string,
    admin: handle(await mint({ repoKey: key, scopes: ["admin"] }, nowMs)),
    as: handle,
    actions: handle(),
    mint: (claims: Parameters<typeof mint>[0], ttlMs?: number) => mint({ repoKey: key, ...claims }, harness.clock.now(), ttlMs),
  };
  must(await push(repo, log.entries[0]));
  return repo;
}

/** What signs at the time of the host's clock, whatever the log has reached. */
export const now = (repo: { readonly clock: { now(): number } }) => ({ at: repo.clock.now() });

type Target = { readonly log: Log; readonly actions: any };

/** Uploads the blobs an artifact names and submits it. */
export async function push(repo: Target, entry: { readonly digest: string; readonly artifact: any }, as = repo.actions) {
  for (const sha256 of new Set(core.namedBlobs(entry.artifact).map((blob) => blob.sha256))) {
    must(await as.putBlob(repo.log.blobs.get(sha256)));
  }
  return (await as.submitArtifact(entry.artifact)) as core.Result<{ digest: string }>;
}

/** Submits every artifact that was added to the log since the last call, and returns the digest of the last one. */
export async function sync(repo: Repo): Promise<string> {
  const { atSeq: held } = must(await repo.actions.getFingerprint());
  for (const entry of repo.log.entries) if (entry.seq > held) must(await push(repo, entry));
  return repo.log.entries.at(-1).digest;
}

/** Runs SQL inside the actor through the test-only action. */
export function execSql<T = Record<string, unknown>>(repo: { readonly actions: unknown }, query: string, ...bindings: unknown[]): Promise<T[]> {
  return (repo.actions as { execSql(query: string, ...bindings: unknown[]): Promise<T[]> }).execSql(query, ...bindings);
}

/** The digests of the stages that the host has collected, sorted. */
export const collected = async (repo: { readonly actions: unknown }): Promise<string[]> =>
  (await execSql<{ digest: string }>(repo, "SELECT digest FROM gc_stage_tombstones ORDER BY digest")).map(({ digest }) => digest);

export async function count(repo: { readonly actions: unknown }, from: string, ...bindings: unknown[]): Promise<number> {
  return (await execSql<{ n: number }>(repo, `SELECT COUNT(*) AS n FROM ${from}`, ...bindings))[0]!.n;
}

export function request(repo: Repo, path: string, init: RequestInit = {}, token: string | null = repo.token): Promise<Response> {
  const headers = new Headers(init.headers);
  if (token !== null) headers.set("authorization", `Bearer ${token}`);
  return repo.actions.fetch(path, { ...init, headers });
}

export async function json(repo: Repo, path: string, init: RequestInit = {}, token: string | null = repo.token) {
  const response = await request(repo, path, init, token);
  return { status: response.status, headers: response.headers, body: (await response.json()) as any };
}

/** Posts a canonical manifest, as §21.1 asks for. */
export const post = (repo: Repo, artifact: unknown, token: string | null = repo.token, path = "/artifacts") =>
  json(repo, path, { method: "POST", body: kit.jcs(artifact) }, token);

/** A change to an artifact that makes its signature wrong. */
const tampered = ([entry, ...rest]: any[]) => [{ ...entry, sig: `AAAA${entry.sig.slice(4)}` }, ...rest];

/** An artifact whose first signature does not verify. */
export const forge = async (repo: { readonly log: Log }, kind = "stage", body?: unknown) =>
  repo.log.make(kind, body ?? (await repo.log.stageBody()), { by: kind === "stage" ? "builder" : "founder", sign: tampered });

/** Withdraws a key that no other fixture uses. */
export const makeRevocation = (repo: { readonly log: Log }, keyId = "auditor") => repo.log.make("revocation", { keyIds: [keyId], reason: "lost" });

/** Exports the repository, verifies it offline with its blobs, and has the host verify and rebuild itself. */
export async function expectIntactLog(repo: Repo): Promise<void> {
  const bundle = must(await repo.actions.exportBundle());
  const { result } = must(await core.verifyBundle(bundle, { expectedId: repo.repoId, verifyBlobs: true }));
  const { fingerprint } = must(await repo.actions.getFingerprint());
  expect(must(await repo.admin.verifyAndRebuild())).toMatchObject({
    artifactCount: result.artifactCount,
    fingerprint,
    repaired: [],
  });
  expect(must(await repo.actions.getFingerprint()).fingerprint).toEqual(fingerprint);
}

export function randomBytes(size: number): Uint8Array {
  const bytes = new Uint8Array(size);
  for (let offset = 0; offset < size; offset += 65_536) crypto.getRandomValues(bytes.subarray(offset, Math.min(size, offset + 65_536)));
  return bytes;
}

export type BlobOp = "get" | "put" | "head" | "delete";

/** A blob store whose calls a test can hold, fail, or count. */
export class ControlledBlobStore implements BedstoneBlobStore {
  readonly inner = new MemoryBlobStore();
  readonly calls: Record<BlobOp, number> = { get: 0, put: 0, head: 0, delete: 0 };
  handlers: Partial<Record<BlobOp, (key: string) => Promise<void>>> = {};

  private async enter(op: BlobOp, key: string): Promise<void> {
    this.calls[op]++;
    await this.handlers[op]?.(key);
  }
  async get(key: string) {
    await this.enter("get", key);
    return this.inner.get(key);
  }
  async put(key: string, bytes: Uint8Array) {
    await this.enter("put", key);
    return this.inner.put(key, bytes);
  }
  async head(key: string) {
    await this.enter("head", key);
    return this.inner.head(key);
  }
  async delete(key: string) {
    await this.enter("delete", key);
    return this.inner.delete(key);
  }
  has(sha256: string): boolean {
    return this.inner.keys().some((key) => key.includes(sha256));
  }
}

/** Holds callers until `open()`. */
export function createGate() {
  let open!: () => void;
  const opened = new Promise<void>((resolve) => (open = resolve));
  let entered = 0;
  return {
    open,
    async pass() {
      entered++;
      await opened;
    },
    waitUntilEntered: (n = 1) => waitFor(`${n} callers at the gate`, () => entered >= n),
  };
}
