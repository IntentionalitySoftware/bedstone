import {
  buildWebAuthnChallenge,
  bytesToBase64Url,
  computeTreeDigest,
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  generateEd25519KeyPair,
  p1363ToDerSignature,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  type ApprovalManifestUnsigned,
  type CommitManifestUnsigned,
  type FileEntry,
  type FileTree,
  type InceptionManifestUnsigned,
  type EcdsaP256PublicKeyJwk,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type UnsignedArtifact,
  type WebAuthnEs256Signature,
} from "@bedstone/core";
import { mkdtempSync } from "node:fs";
import { rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actor, setup } from "rivetkit";
import { setupTest } from "rivetkit/test";
import { afterAll, type TestContext } from "vitest";
import {
  createBedstoneActor,
  MemoryBlobStore,
  signCapabilityToken,
  type BedstoneActorOptions,
  type BedstoneBlobStore,
  type CapabilityScope,
} from "../src/index.js";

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

export const HMAC_SECRET = "bedstone-rivet-test-hmac-secret-0123456789";
export const MINUTE_MS = 60_000;
export const HOUR_MS = 60 * MINUTE_MS;
export const ORIGIN = "https://bedstone.dev";

export type KeyPair = Awaited<ReturnType<typeof generateEd25519KeyPair>>;
export type SignedTree = Awaited<ReturnType<typeof makeTree>>;
export type Harness = Awaited<ReturnType<typeof startHarness>>;
export type Repo = Awaited<ReturnType<typeof createRepo>>;

export const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export async function waitFor(what: string, check: () => boolean | Promise<boolean>): Promise<void> {
  for (let i = 0; i < 600; i++) {
    if (await check()) return;
    await sleep(25);
  }
  throw new Error(`timed out waiting for ${what}`);
}

type ResultLike<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: unknown };

export function must<T>(result: ResultLike<T>): T {
  if (!result.ok) throw new Error(`expected ok, got ${JSON.stringify(result.error)}`);
  return result.value;
}

export function refusal(result: ResultLike<unknown>): Record<string, unknown> {
  if (result.ok) throw new Error(`expected a refusal, got ${JSON.stringify(result.value)}`);
  return result.error as Record<string, unknown>;
}

/** The system clock plus an offset, so a test can move an actor hours ahead without waiting. */
export function createTestClock() {
  let offset = 0;
  return {
    now: () => Date.now() + offset,
    advance(ms: number) {
      offset += ms;
    },
  };
}

/**
 * Starts the real engine with one Bedstone actor. `execSql` is added to the actor for tests only, to look at tables and
 * to corrupt them.
 */
export async function startHarness(
  t: TestContext,
  options: BedstoneActorOptions = {},
  extraActions: Record<string, (c: any, ...args: any[]) => unknown> = {},
) {
  const clock = createTestClock();
  const definition = createBedstoneActor({
    tokenVerifier: { hmacSecret: HMAC_SECRET },
    clock,
    ...options,
  });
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
  const registry = setup({
    use: { bedstone },
    maxIncomingMessageSize: 32 * 1024 * 1024,
    maxOutgoingMessageSize: 32 * 1024 * 1024,
  });
  const { client } = await setupTest(t, registry);
  // Otherwise this registry keeps serving, and the engine may place a later test's actor on it.
  t.onTestFinished(() => registry.shutdown());
  return { client, clock, registry };
}

export async function makeTree(files: Record<string, string | Uint8Array>) {
  const tree: Record<string, FileEntry> = {};
  const blobs: Record<string, Uint8Array> = {};
  for (const [path, content] of Object.entries(files)) {
    const bytes = typeof content === "string" ? utf8Encode(content) : content;
    const sha256 = await sha256Hex(bytes);
    tree[path] = { sha256, size: bytes.byteLength, mode: "100644" };
    blobs[sha256] = bytes;
  }
  return {
    tree: tree as FileTree,
    treeDigest: must(await computeTreeDigest(tree)),
    blobs,
  };
}

export function randomBytes(size: number): Uint8Array {
  const bytes = new Uint8Array(size);
  for (let offset = 0; offset < size; offset += 65_536) {
    crypto.getRandomValues(bytes.subarray(offset, Math.min(size, offset + 65_536)));
  }
  return bytes;
}

export async function digestOf(artifact: unknown): Promise<string> {
  return must(await digestManifest(artifact as Record<string, unknown>));
}

export async function sign<T extends UnsignedArtifact>(pair: KeyPair, signerId: string, unsigned: T) {
  return {
    ...unsigned,
    signatures: [must(await signArtifactEd25519(pair.privateKey, signerId, unsigned))],
  };
}

export async function mint(
  bedstoneId: string,
  scopes: readonly CapabilityScope[],
  options: {
    readonly keyId?: string;
    readonly ttlMs?: number;
    readonly nowMs?: number;
    readonly repoKey?: string;
  } = {},
): Promise<string> {
  return must(
    await signCapabilityToken(
      {
        bedstoneId,
        scopes,
        keyId: options.keyId ?? "test-key",
        ttlMs: options.ttlMs ?? 900_000,
        ...(options.nowMs !== undefined ? { nowMs: options.nowMs } : {}),
        ...(options.repoKey !== undefined ? { repoKey: options.repoKey } : {}),
      },
      { hmacSecret: HMAC_SECRET },
    ),
  );
}

/** Lets the founder commit and promote without the finance approval. */
export function ungated(policy: Policy): Policy {
  const { approvalGates: _approvalGates, ...rest } = policy;
  return rest;
}

/** Creates a repository: founder promotes, steward revokes, finance approves, agent stages. */
export async function createRepo(
  harness: Harness,
  options: {
    readonly policy?: (policy: Policy) => Policy;
    readonly files?: Record<string, string | Uint8Array>;
    /** Gives every token the actor's `repoKey`. */
    readonly bindTokens?: boolean;
  } = {},
) {
  const key = `repo-${crypto.randomUUID()}`;
  const binding = options.bindTokens === true ? { repoKey: key } : {};
  const t0 = harness.clock.now() - 2 * MINUTE_MS;
  const [founder, steward, finance, agent, compromised] = (await Promise.all(
    Array.from({ length: 5 }, () => generateEd25519KeyPair()),
  )) as [KeyPair, KeyPair, KeyPair, KeyPair, KeyPair];
  const signer = (id: string, pair: KeyPair, extra: object) => ({
    id,
    algorithm: "ed25519" as const,
    public_key: pair.publicKeyBase64Url,
    ...extra,
  });
  const base = {
    signers: {
      founder: signer("founder", founder, { roles: ["promoter", "contributor", "observer"] }),
      steward: signer("steward", steward, { roles: ["steward", "contributor"] }),
      finance: signer("finance", finance, { roles: ["approver"], approvalScopes: ["finance"] }),
      agent: signer("agent", agent, { roles: ["stage", "contributor"] }),
      compromised: signer("compromised", compromised, { roles: ["stage"] }),
    },
    promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
    policyQuorum: { k: 1, roles: ["promoter"] },
    emergencyRevocation: { k: 1, roles: ["steward"] },
    approvalGates: [{ scope: "finance", k: 1, refs: ["main"], distinctFromAuthor: true }],
  } as unknown as Policy;
  const policy = options.policy ? options.policy(base) : base;
  const init = await makeTree({ "README.md": `${key}\n`, ...options.files });
  const inception = await sign<InceptionManifestUnsigned>(founder, "founder", {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: t0,
    rp_id: "bedstone.dev",
    allowed_origins: [ORIGIN],
    policy,
    initial_tree: init.tree,
    tree_digest: init.treeDigest,
  });
  const incDigest = await digestOf(inception);
  const bedstoneId = formatBedstoneId(incDigest);
  const nowMs = harness.clock.now();
  const token = await mint(bedstoneId, ["read", "stage", "append", "promote"], { nowMs, ...binding });
  const handle = harness.client.bedstone.getOrCreate([key]);
  must(await handle.submitArtifact({ artifact: inception, blobs: init.blobs, token }));
  return {
    key, handle, t0, policy, init, inception, incDigest, bedstoneId, token,
    clock: harness.clock,
    readToken: await mint(bedstoneId, ["read"], { keyId: "reader", nowMs, ...binding }),
    stageToken: await mint(bedstoneId, ["stage"], { keyId: "stager", nowMs, ...binding }),
    telemetryToken: await mint(bedstoneId, ["telemetry"], { keyId: "observer", nowMs, ...binding }),
    founder, steward, finance, agent, compromised,
  };
}

/** Runs SQL inside the actor through the test-only action. */
export function execSql<T = Record<string, unknown>>(
  repo: { readonly handle: unknown },
  query: string,
  ...bindings: unknown[]
): Promise<T[]> {
  return (
    repo.handle as { execSql(query: string, ...bindings: unknown[]): Promise<T[]> }
  ).execSql(query, ...bindings);
}

export async function count(repo: Repo, from: string, ...bindings: unknown[]): Promise<number> {
  return (await execSql<{ n: number }>(repo, `SELECT COUNT(*) AS n FROM ${from}`, ...bindings))[0]!.n;
}

export function submit(
  repo: Repo,
  artifact: unknown,
  blobs?: Record<string, Uint8Array>,
  token = repo.token,
) {
  return repo.handle.submitArtifact({
    artifact: artifact as never,
    ...(blobs !== undefined ? { blobs } : {}),
    token,
  });
}

export function makeStage(
  repo: Repo,
  stageId: string,
  tree: SignedTree,
  options: {
    readonly signer?: { readonly pair: KeyPair; readonly id: string };
    readonly extra?: Partial<StageManifestUnsigned>;
  } = {},
) {
  const signer = options.signer ?? { pair: repo.agent, id: "agent" };
  return sign<StageManifestUnsigned>(signer.pair, signer.id, {
    format: FORMAT_VERSION,
    kind: "stage",
    bedstone_id: repo.bedstoneId,
    policy_ref: repo.incDigest,
    stage_id: stageId,
    base_commit: repo.incDigest,
    parents: [repo.incDigest],
    signed_at: repo.clock.now(),
    tree: tree.tree,
    tree_digest: tree.treeDigest,
    summary: stageId,
    target_ref: "main",
    ...options.extra,
  });
}

export function makeCommit(repo: Repo, tree: SignedTree, parent = repo.incDigest, message = "commit") {
  return sign<CommitManifestUnsigned>(repo.founder, "founder", {
    format: FORMAT_VERSION,
    kind: "commit",
    bedstone_id: repo.bedstoneId,
    ref: "main",
    parents: [parent],
    signed_at: repo.clock.now(),
    tree: tree.tree,
    tree_digest: tree.treeDigest,
    message,
  });
}

export function unsignedApproval(
  repo: Repo,
  target: string,
  decision: "approved" | "rejected",
  extra: Partial<ApprovalManifestUnsigned> = {},
): ApprovalManifestUnsigned {
  return {
    format: FORMAT_VERSION,
    kind: "approval",
    bedstone_id: repo.bedstoneId,
    policy_ref: repo.incDigest,
    parents: [repo.incDigest],
    signed_at: repo.clock.now(),
    target_digest: target,
    decision,
    scope: "finance",
    ...extra,
  };
}

export function makeDecision(repo: Repo, target: string, decision: "approved" | "rejected") {
  return sign(repo.finance, "finance", unsignedApproval(repo, target, decision));
}

export function makePromote(
  repo: Repo,
  stageDigest: string,
  tree: SignedTree,
  approvals: readonly string[] = [],
  parent = repo.incDigest,
) {
  return sign<PromoteManifestUnsigned>(repo.founder, "founder", {
    format: FORMAT_VERSION,
    kind: "promote",
    bedstone_id: repo.bedstoneId,
    ref: "main",
    parents: [parent],
    signed_at: repo.clock.now(),
    stage_digest: stageDigest,
    ...(approvals.length > 0 ? { approval_digests: [...approvals] } : {}),
    tree: tree.tree,
    tree_digest: tree.treeDigest,
    message: "promote",
  });
}

export function makePolicy(repo: Repo, policy: Policy, signerId: "founder" | "steward" = "founder") {
  return sign<PolicyManifestUnsigned>(repo[signerId], signerId, {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: repo.bedstoneId,
    ref: "main",
    parents: [repo.incDigest],
    signed_at: repo.clock.now(),
    policy,
    reason: "policy change",
  });
}

/** The revocation of "compromised" that the steward can sign alone. */
export function makeEmergencyRevocation(repo: Repo) {
  return makePolicy(
    repo,
    {
      ...repo.policy,
      signers: {
        ...repo.policy.signers,
        compromised: { ...repo.policy.signers["compromised"]!, revoked: true },
      },
    },
    "steward",
  );
}

export function request(repo: Repo, path: string, init: RequestInit = {}, token: string | null = repo.token) {
  const headers = new Headers(init.headers);
  if (token !== null) headers.set("authorization", `Bearer ${token}`);
  return repo.handle.fetch(path, { ...init, headers });
}

export async function requestJson(
  repo: Repo,
  path: string,
  init: RequestInit = {},
  token: string | null = repo.token,
): Promise<{ status: number; headers: Headers; body: any }> {
  const response = await request(repo, path, init, token);
  return { status: response.status, headers: response.headers, body: await response.json() };
}

export function postArtifact(
  repo: Repo,
  artifact: unknown,
  blobs: Record<string, Uint8Array> = {},
  token: string | null = repo.token,
) {
  return requestJson(
    repo,
    "/artifacts",
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        artifact,
        blobs: Object.fromEntries(
          Object.entries(blobs).map(([sha, bytes]) => [sha, bytesToBase64Url(bytes)]),
        ),
      }),
    },
    token,
  );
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
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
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

export async function generateP256KeyPair() {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const { x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    privateKey: pair.privateKey,
    publicKeyJwk: { kty: "EC", crv: "P-256", x: x!, y: y! } as EcdsaP256PublicKeyJwk,
  };
}

/** Signs as a passkey would; `be` sets the backup-eligible flag that marks a synced credential. */
export async function signWebAuthn(
  privateKey: CryptoKey,
  signerId: string,
  manifest: UnsignedArtifact,
  options: { readonly be?: boolean } = {},
): Promise<WebAuthnEs256Signature> {
  const challenge = must(buildWebAuthnChallenge(await digestOf(manifest)));
  const digest = async (bytes: Uint8Array) =>
    new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));
  const authData = new Uint8Array(37);
  authData.set(await digest(utf8Encode("bedstone.dev")), 0);
  authData[32] = 0x01 | 0x04 | (options.be === true ? 0x08 : 0);
  new DataView(authData.buffer).setUint32(33, 1, false);
  const clientData = utf8Encode(
    JSON.stringify({
      type: "webauthn.get",
      challenge: challenge.base64url,
      origin: ORIGIN,
      crossOrigin: false,
    }),
  );
  const signed = new Uint8Array(69);
  signed.set(authData, 0);
  signed.set(await digest(clientData), 37);
  const raw = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signed),
  );
  return {
    algorithm: "webauthn-es256",
    signer_id: signerId,
    authenticator_data: bytesToBase64Url(authData),
    client_data_json: bytesToBase64Url(clientData),
    signature: bytesToBase64Url(must(p1363ToDerSignature(raw))),
  };
}
