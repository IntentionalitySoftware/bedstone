import { env, runInDurableObject } from "cloudflare:test";
import {
  bytesToBase64Url,
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  type ApprovalManifestUnsigned,
  type CommitManifestUnsigned,
  type InceptionManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type UnsignedArtifact,
} from "@bedstone/core";
import { formatR2BlobKey } from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

export type KeyPair = Awaited<ReturnType<typeof generateEd25519KeyPair>>;
export type SignedTree = Awaited<ReturnType<typeof makeTreeWithBlobs>>;
export type HostRepo = Awaited<ReturnType<typeof setupHostRepo>>;

export const HOUR_MS = 3_600_000;
export const YEAR_MS = 365 * 24 * HOUR_MS;

export const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export function must<T>(
  result: { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: unknown },
): T {
  if (!result.ok) throw new Error(`expected ok, got ${JSON.stringify(result.error)}`);
  return result.value;
}

export function filled(size: number, byte: number): Uint8Array {
  return new Uint8Array(size).fill(byte);
}

export function randomBytes(size: number): Uint8Array {
  const bytes = new Uint8Array(size);
  for (let offset = 0; offset < size; offset += 65_536) {
    crypto.getRandomValues(bytes.subarray(offset, Math.min(size, offset + 65_536)));
  }
  return bytes;
}

export function encodeBlobs(blobs: Record<string, Uint8Array>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(blobs).map(([sha, bytes]) => [sha, bytesToBase64Url(bytes)]),
  );
}

export async function digestOf(artifact: unknown): Promise<string> {
  return must(await digestManifest(artifact as Record<string, unknown>));
}

export async function sign<T extends UnsignedArtifact>(pair: KeyPair, signerId: string, unsigned: T) {
  return { ...unsigned, signatures: [await mustSignEd25519(pair, signerId, unsigned)] };
}

/** Removes the default finance gate so the founder can commit and promote alone. */
export function ungated(policy: Policy): Policy {
  const { approvalGates: _approvalGates, ...rest } = policy;
  return rest;
}

export async function setupHostRepo(
  label: string,
  options: { readonly t0?: number; readonly policy?: (policy: Policy) => Policy } = {},
) {
  const repoName = `${label}-${crypto.randomUUID()}`;
  const t0 = options.t0 ?? Date.now() - 120_000;
  const [founder, steward, finance, agent, compromised] = await Promise.all(
    Array.from({ length: 5 }, () => generateEd25519KeyPair()),
  ) as [KeyPair, KeyPair, KeyPair, KeyPair, KeyPair];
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
  const init = await makeTreeWithBlobs({ "README.md": `${repoName}\n` });
  const inception = await sign<InceptionManifestUnsigned>(founder, "founder", {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: t0,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy,
    initial_tree: init.tree,
    tree_digest: init.treeDigest,
  });
  const incDigest = await digestOf(inception);
  const bedstoneId = formatBedstoneId(incDigest);
  const token = await mintTestToken(bedstoneId, ["read", "stage", "append", "promote"], { ttlMs: 900_000 });
  const readToken = await mintTestToken(bedstoneId, ["read"], { keyId: "reader", ttlMs: 900_000 });
  const stageToken = await mintTestToken(bedstoneId, ["stage"], { keyId: "stager", ttlMs: 900_000 });
  const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoName));
  must(await stub.inception({ artifact: inception, blobs: init.blobs, token, nowMs: t0 }));
  return {
    stub, repoName, t0, policy, bedstoneId, incDigest, token, readToken, stageToken,
    founder, steward, finance, agent, compromised,
  };
}

export async function makeStage(
  repo: HostRepo,
  stageId: string,
  tree: SignedTree,
  options: {
    readonly signedAt?: number;
    readonly ttlMs?: number;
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
    signed_at: options.signedAt ?? Date.now(),
    tree: tree.tree,
    tree_digest: tree.treeDigest,
    summary: stageId,
    target_ref: "main",
    ...(options.ttlMs !== undefined ? { ttl_ms: options.ttlMs } : {}),
    ...options.extra,
  });
}

export function makeCommit(
  repo: HostRepo,
  tree: SignedTree,
  signedAt: number,
  parent = repo.incDigest,
  message = "commit",
) {
  return sign<CommitManifestUnsigned>(repo.founder, "founder", {
    format: FORMAT_VERSION,
    kind: "commit",
    bedstone_id: repo.bedstoneId,
    ref: "main",
    parents: [parent],
    signed_at: signedAt,
    tree: tree.tree,
    tree_digest: tree.treeDigest,
    message,
  });
}

export function makeFinanceDecision(
  repo: HostRepo,
  target: string,
  decision: "approved" | "rejected",
  signedAt: number,
  comment?: string,
) {
  return sign<ApprovalManifestUnsigned>(repo.finance, "finance", {
    format: FORMAT_VERSION,
    kind: "approval",
    bedstone_id: repo.bedstoneId,
    policy_ref: repo.incDigest,
    parents: [repo.incDigest],
    signed_at: signedAt,
    target_digest: target,
    decision,
    scope: "finance",
    ...(comment !== undefined ? { comment } : {}),
  });
}

export function makePromote(
  repo: HostRepo,
  stageDigest: string,
  tree: SignedTree,
  approvals: readonly string[],
  signedAt: number,
) {
  return sign<PromoteManifestUnsigned>(repo.founder, "founder", {
    format: FORMAT_VERSION,
    kind: "promote",
    bedstone_id: repo.bedstoneId,
    ref: "main",
    parents: [repo.incDigest],
    signed_at: signedAt,
    stage_digest: stageDigest,
    ...(approvals.length > 0 ? { approval_digests: [...approvals] } : {}),
    tree: tree.tree,
    tree_digest: tree.treeDigest,
    message: "promote",
  });
}

export function makePolicy(
  repo: HostRepo,
  policy: Policy,
  options: {
    readonly signer?: "founder" | "steward";
    readonly ref?: string;
    readonly signedAt?: number;
  } = {},
) {
  const signer = options.signer ?? "founder";
  return sign<PolicyManifestUnsigned>(repo[signer], signer, {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: repo.bedstoneId,
    ref: options.ref ?? "main",
    parents: [repo.incDigest],
    signed_at: options.signedAt ?? Date.now(),
    policy,
    reason: "policy change",
  });
}

/** The low-ceremony revocation of "compromised", signed by the steward alone. */
export function makeEmergencyRevocation(repo: HostRepo, ref = "main") {
  return makePolicy(
    repo,
    {
      ...repo.policy,
      signers: {
        ...repo.policy.signers,
        compromised: { ...repo.policy.signers["compromised"]!, revoked: true },
      },
    },
    { signer: "steward", ref },
  );
}

export function postArtifact(
  repo: HostRepo,
  token: string,
  artifact: unknown,
  blobs?: Record<string, Uint8Array>,
) {
  return repo.stub.fetch("https://bedstone.do/artifacts", {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ artifact, ...(blobs ? { blobs: encodeBlobs(blobs) } : {}) }),
  });
}

export function putBlobHttp(repo: HostRepo, token: string, bytes: Uint8Array) {
  return repo.stub.fetch("https://bedstone.do/blobs", {
    method: "PUT",
    headers: { authorization: `Bearer ${token}` },
    body: bytes,
  });
}

export async function resourceStatus(repo: HostRepo) {
  return must(await repo.stub.getResourceStatus({ token: repo.token }));
}

export function setLimits(repo: HostRepo, limits: object): Promise<void> {
  return runInDurableObject(repo.stub, (instance) => {
    instance.setResourceLimits(limits);
  });
}

export function sqlCount(repo: HostRepo, query: string, ...bindings: unknown[]): Promise<number> {
  return runInDurableObject(
    repo.stub,
    (_instance, state) =>
      state.storage.sql.exec<{ c: number }>(query, ...bindings).toArray()[0]?.c ?? 0,
  );
}

export async function inR2(repo: HostRepo, sha256: string): Promise<boolean> {
  return (await env.BEDSTONE_BLOBS.head(formatR2BlobKey(repo.bedstoneId, sha256))) !== null;
}

/** Runs the most aggressive cleanup available: no grace period, a year from now. */
export async function collectEverything(repo: HostRepo) {
  return must(
    await repo.stub.gcStages({
      token: repo.token,
      nowMs: repo.t0 + YEAR_MS,
      orphanBlobGraceMs: 0,
    }),
  );
}

export type BucketOp = "get" | "put" | "head" | "delete";

/** Holds calls inside the DO until `open()`; state is polled because promises cannot cross request contexts. */
export function createGate() {
  let isOpen = false;
  let entered = 0;
  return {
    get entered() {
      return entered;
    },
    open() {
      isOpen = true;
    },
    async pass(): Promise<void> {
      entered++;
      while (!isOpen) await sleep(5);
    },
    async waitUntilEntered(count = 1): Promise<void> {
      for (let i = 0; i < 2_000; i++) {
        if (entered >= count) return;
        await sleep(5);
      }
      throw new Error(`timed out: ${entered}/${count} calls reached the gate`);
    },
  };
}

/** Runs `body` while the DO's R2 binding routes the given operations through `handlers`, counting every call. */
export async function withBucket<T>(
  repo: HostRepo,
  handlers: Partial<Record<BucketOp, (forward: () => Promise<unknown>, call: number) => Promise<unknown>>>,
  body: (calls: Record<BucketOp, number>) => Promise<T>,
): Promise<T> {
  const calls: Record<BucketOp, number> = { get: 0, put: 0, head: 0, delete: 0 };
  type Patchable = { env: Record<string, unknown> };
  const original = await runInDurableObject(repo.stub, (instance) => {
    const target = instance as unknown as Patchable;
    const bucket = target.env["BEDSTONE_BLOBS"] as R2Bucket;
    target.env = {
      ...target.env,
      BEDSTONE_BLOBS: new Proxy(bucket, {
        get(real, prop) {
          const value: unknown = Reflect.get(real, prop, real);
          if (typeof value !== "function") return value;
          if (typeof prop !== "string" || !(prop in calls)) return value.bind(real);
          const op = prop as BucketOp;
          return (...args: unknown[]) => {
            const call = calls[op]++;
            const forward = () => value.apply(real, args) as Promise<unknown>;
            const handler = handlers[op];
            return handler ? handler(forward, call) : forward();
          };
        },
      }),
    };
    return bucket;
  });
  try {
    return await body(calls);
  } finally {
    await runInDurableObject(repo.stub, (instance) => {
      const target = instance as unknown as Patchable;
      target.env = { ...target.env, BEDSTONE_BLOBS: original };
    });
  }
}
