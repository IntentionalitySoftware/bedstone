import {
  appendArtifact,
  canonicalizeJcs,
  digestSigned,
  isDigest,
  namedBlobs,
  ok,
  signManifest,
  verifyCandidate,
  webauthnChallenge,
  type Artifact,
  type BlobSource,
  type SignerRef,
  type Unsigned,
} from "@bedstone/core";
import { resolve } from "node:path";
import type { Values } from "./args.js";
import type { Context } from "./context.js";
import { writeFileAtomic } from "./files.js";
import { loadSigningKey, readKeyFile, type SigningKey } from "./keys.js";
import { openRepo, renderValue, resolveDigest, type Repo } from "./repo.js";
import { fail, type CliResult, type Output } from "./result.js";
import { LOCK_LOST, appendToStore, blobsOf, currentStore, keysDirectory, readConfig, saveBlobs, storePaths, withStoreLock } from "./store.js";

/** The options of every command that signs an artifact. */
export const SIGNING = {
  key: "list",
  signer: "csv",
  prepare: "text",
  "signed-at": "integer",
} as const;
export const SIGNING_USAGE = "[--key <id|file>]... [--signer <id>]... [--prepare <file>] [--signed-at <ms>]";

/** A stage or a record can also be signed under a delegation (§9). */
export const DELEGATED_SIGNING = { ...SIGNING, delegation: "text" } as const;

type SigningValues = Values<typeof SIGNING> & { readonly delegation?: string | undefined };

/** Each member of a union without its signers, which the signing options add. */
type Draft<T> = T extends unknown ? Omit<T, "signers"> : never;
export type ArtifactDraft = Draft<Unsigned<Artifact>>;

/** What `--prepare` writes: an artifact whose signers are fixed and who can now each sign its digest. */
export interface DraftFile {
  readonly type: "bedstone-draft";
  readonly digest: string;
  /** The challenge a passkey signs (§3.6). */
  readonly webauthnChallenge: string;
  readonly manifest: Unsigned<Artifact>;
}

const MIRROR = "This store mirrors the log of a host, which assigns its sequence numbers. Write with --remote, then run `bedstone sync`.";

/** Opens the repository that a command adds an artifact to. */
export async function openForWrite(context: Context): Promise<CliResult<Repo>> {
  if (context.globals.bundle !== undefined) return fail("A bundle is read-only: use --dir or --remote");
  const repo = await openRepo(context);
  return repo.ok && repo.value.store?.mirror ? fail(MIRROR) : repo;
}

export async function loadKeys(context: Context, specs: readonly string[]): Promise<CliResult<readonly SigningKey[]>> {
  const { dir } = context.globals;
  const keys: SigningKey[] = [];
  for (const spec of specs) {
    const file = await readKeyFile(spec, keysDirectory(dir), context);
    const key = file.ok ? await loadSigningKey(file.value) : file;
    if (!key.ok) return key;
    keys.push(key.value);
  }
  return ok(keys);
}

async function keySpecs(context: Context, values: SigningValues): Promise<CliResult<readonly string[]>> {
  if (values.key.length > 0 || values.signer !== undefined) return ok(values.key);
  const config = await readConfig(storePaths(context.globals.dir));
  if (!config.ok) return config;
  const { defaultKeyId } = config.value;
  return defaultKeyId !== undefined ? ok([defaultKeyId]) : fail("Name the signing key with --key <id|file>");
}

function repeatedId(ids: readonly string[]): string | undefined {
  return ids.find((id, index) => ids.indexOf(id) !== index);
}

/**
 * Completes a draft with its signers, then signs and appends it. With `--prepare` it writes the draft
 * for `bedstone sign` and `bedstone submit` instead, because every signer must be known before
 * anyone signs (§3.3).
 */
export async function write(
  context: Context,
  repo: Repo | undefined,
  values: SigningValues,
  draft: ArtifactDraft | ((signerIds: readonly string[]) => ArtifactDraft),
  blobs: ReadonlyMap<string, Uint8Array> = new Map(),
  extra: Readonly<Record<string, unknown>> = {},
): Promise<CliResult<Output>> {
  const specs = await keySpecs(context, values);
  const keys = specs.ok ? await loadKeys(context, specs.value) : specs;
  if (!keys.ok) return keys;
  const ids = [...keys.value.map(({ id }) => id), ...(values.signer ?? [])];
  const repeated = repeatedId(ids);
  if (repeated !== undefined) return fail(`The key "${repeated}" can sign only once`);

  let signers: readonly SignerRef[] = ids.map((keyId) => ({ keyId }));
  if (values.delegation !== undefined) {
    const delegation = await resolveDigest({ repo: repo! }, values.delegation);
    if (!delegation.ok) return delegation;
    if (ids.length !== 1) return fail("A delegated artifact has exactly one signer");
    signers = [{ keyId: ids[0]!, delegation: delegation.value }];
  }
  const unsigned = { ...(typeof draft === "function" ? draft(ids) : draft), signers } as Unsigned<Artifact>;
  if (values.prepare !== undefined) return prepare(context, repo, unsigned, blobs, values.prepare, extra);
  if (values.signer !== undefined) return fail("--signer names a key that signs elsewhere, so it needs --prepare <file>");

  const signed = await signManifest(unsigned, keys.value.map(({ sign }) => sign));
  if (!signed.ok) return signed;
  return append(context, repo, signed.value.artifact as Artifact, blobs, extra);
}

async function prepare(
  context: Context,
  repo: Repo | undefined,
  manifest: Unsigned<Artifact>,
  blobs: ReadonlyMap<string, Uint8Array>,
  path: string,
  extra: Readonly<Record<string, unknown>>,
): Promise<CliResult<Output>> {
  const canonical = canonicalizeJcs(manifest);
  if (!canonical.ok) return canonical;
  const digest = await digestSigned(manifest);
  if (!digest.ok) return digest;
  const challenge = webauthnChallenge(digest.value);
  if (!challenge.ok) return challenge;
  const draft: DraftFile = {
    type: "bedstone-draft",
    digest: digest.value,
    webauthnChallenge: challenge.value.base64url,
    manifest: JSON.parse(canonical.value) as Unsigned<Artifact>,
  };
  const named = blobsOf(manifest as Artifact, blobs);
  const saved = repo?.host ? await repo.host.putBlobs(newBlobs(repo, named)) : await saveBlobs(storePaths(context.globals.dir), named);
  if (!saved.ok) return saved;
  if (path !== "-") {
    const written = await writeFileAtomic(resolve(context.io.cwd, path), `${JSON.stringify(draft, null, 2)}\n`, { label: "draft" });
    if (!written.ok) return written;
  }
  const value = { ...extra, ...draft };
  const { manifest: _, ...summary } = value;
  return ok({ value, lines: [`Prepared ${manifest.kind} ${digest.value}`, ...renderValue(summary, "  ")] });
}

/** The blobs that no artifact in the log names, which are the ones a host may lack. */
function newBlobs({ state }: Repo, blobs: ReadonlyMap<string, Uint8Array>): ReadonlyMap<string, Uint8Array> {
  if (blobs.size === 0) return blobs;
  const held = new Set(state.log.flatMap(({ artifact }) => namedBlobs(artifact).map(({ sha256 }) => sha256)));
  return new Map([...blobs].filter(([sha256]) => !held.has(sha256)));
}

function overlay(added: ReadonlyMap<string, Uint8Array>, held: BlobSource): BlobSource {
  return { get: (sha256) => added.get(sha256) ?? held.get(sha256) };
}

/** Checks a signed artifact against the verified state, then adds it to the store or sends it to the host. */
export async function append(
  context: Context,
  repo: Repo | undefined,
  artifact: Artifact,
  blobs: ReadonlyMap<string, Uint8Array>,
  extra: Readonly<Record<string, unknown>> = {},
): Promise<CliResult<Output>> {
  if (!repo) return fail("An inception artifact is appended by `bedstone init`");
  const nowMs = context.io.now();
  const { store, host, state } = repo;
  // The host checks its own blobs. It may hold ones that this copy of the log does not say it has.
  const verified = await verifyCandidate(state, artifact, { nowMs, ...(store ? { blobs: overlay(blobs, repo.blobs) } : {}) });
  if (!verified.ok) return verified;
  const { digest } = verified.value;
  const named = blobsOf(artifact, blobs);
  let seq: number | undefined;
  if (store) {
    const saved = await saveBlobs(store.paths, named);
    if (!saved.ok) return saved;
    // Another process may have written since this one read the log, so the position is assigned under the lock.
    const appended = await withStoreLock(store.paths, async (lock) => {
      const current = await currentStore(store);
      if (!current.ok) return current;
      let accepted = verified.value;
      if (current.value !== store) {
        if (current.value.mirror) return fail(MIRROR);
        const again = await verifyCandidate(current.value.state, artifact, { nowMs, blobs: overlay(blobs, current.value.blobs) });
        if (!again.ok) {
          const message = `${again.error.message} (another process changed the store while this command ran: run it again)`;
          return { ok: false, error: { ...again.error, message } };
        }
        accepted = again.value;
      }
      const next = current.value.lastSeq + 1;
      if (!(await lock.held())) return fail(LOCK_LOST);
      const written = await appendToStore(current.value, { seq: next, digest, artifact: accepted.artifact });
      if (!written.ok) return written;
      await appendArtifact(current.value.state, accepted, next);
      return ok(next);
    });
    if (!appended.ok) return appended;
    seq = appended.value;
  } else {
    const uploaded = await host!.putBlobs(newBlobs(repo, named));
    if (!uploaded.ok) return uploaded;
    const posted = await post(host!, "/artifacts", artifact, digest);
    if (!posted.ok) return posted;
    seq = posted.value;
  }
  const value = { kind: artifact.kind, digest, repoId: state.repoId, ...(seq !== undefined ? { seq } : {}), ...extra };
  const { kind: _, digest: __, ...summary } = value;
  return ok({ value, lines: [`Appended ${artifact.kind} ${digest}`, ...renderValue(summary, "  ")] });
}

/** Sends an artifact. Returns the sequence number the host gave it, when the host says. */
export async function post(
  host: NonNullable<Repo["host"]>,
  path: "/artifacts" | "/inception",
  artifact: Artifact,
  digest: string,
): Promise<CliResult<number | undefined>> {
  const body = canonicalizeJcs(artifact);
  if (!body.ok) return body;
  const posted = await host.post(path, body.value);
  if (!posted.ok) return posted;
  const accepted = posted.value as { readonly digest?: unknown; readonly seq?: unknown } | null;
  if (isDigest(accepted?.digest) && accepted.digest !== digest) {
    return { ok: false, error: { code: "DigestMismatch", message: "The host accepted another artifact", expected: digest, actual: accepted.digest } };
  }
  return ok(Number.isSafeInteger(accepted?.seq) ? (accepted!.seq as number) : undefined);
}

/** The members that every artifact but the first one has (§5.1). */
export function commonMembers(
  context: Context,
  { state }: Repo,
  signedAt: number | undefined,
): { readonly version: "0.3"; readonly repoId: string; readonly policyRef: string; readonly signedAt: number } {
  return { version: "0.3", repoId: state.repoId, policyRef: state.activePolicyDigest, signedAt: signedAt ?? context.io.now() };
}
