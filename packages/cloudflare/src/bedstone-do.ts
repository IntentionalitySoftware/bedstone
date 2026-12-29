import { DurableObject } from "cloudflare:workers";
import {
  canonicalizeJcs,
  createFixedClock,
  createSystemClock,
  createWebCryptoPort,
  digestManifest,
  encodeBundle,
  err,
  formatBedstoneId,
  ok,
  parseStrictCanonicalJson,
  reduceProjections,
  sha256Hex,
  validateSignedArtifact,
  verifyArtifact,
  verifyRepository,
  type BedstoneError,
  type ClockPort,
  type FileTree,
  type Policy,
  type Result,
  type SignedArtifact,
  type VerifiedArtifactEntry,
  type VerifiedRepoState,
} from "@bedstone/core";
import {
  createDoBlobStorePort,
  fetchVerifiedBlob,
  formatR2BlobKey,
  hasInlineBlobSync,
  storeBlob,
  writeInlineBlobSync,
} from "./blobs.js";
import {
  buildClaimCheckEvent,
  createQueueOutboxEmitter,
  outboxRowToClaimCheck,
  type OutboxRow,
} from "./events.js";
import {
  applyVerifiedArtifactSync,
  detectProjectionDivergenceSync,
  querySearchFtsSync,
  readRepoStateResponseSync,
  rebuildDerivedProjectionsSync,
} from "./projection-sql.js";
import { initializeSchema } from "./schema.js";
import {
  extractBearerToken,
  requiredScopeForArtifactKind,
  verifyCapabilityToken,
} from "./tokens.js";
import {
  bedstoneErrorToHttpStatus,
  INLINE_BLOB_MAX_BYTES,
  type AdminRequest,
  type BedstoneEnv,
  type BedstoneOutboxEmitter,
  type CapabilityScope,
  type CapabilityTokenVerifierConfig,
  type ClaimCheckEvent,
  type DrainOutboxRequest,
  type DrainOutboxResult,
  type ExportBundleResponse,
  type GcStagesRequest,
  type GcStagesResult,
  type GetBlobRequest,
  type GetBlobResponse,
  type GetFileRequest,
  type GetFileResponse,
  type InceptionRequest,
  type PutBlobRequest,
  type PutBlobResponse,
  type ReadRequest,
  type RepoStateResponse,
  type SearchEntityKind,
  type SearchRequest,
  type SearchResponse,
  type SubmitArtifactRequest,
  type SubmitArtifactResponse,
  type VerifyAndRebuildResult,
} from "./types.js";

interface StoredArtifactRow {
  readonly seq: number;
  readonly digest: string;
  readonly kind: string;
  readonly parent_digests: string;
  readonly raw_json: string;
  readonly created_at: number;
}

function collectArtifactTreeBlobHashes(artifact: SignedArtifact): Set<string> {
  const hashes = new Set<string>();
  const addTree = (tree: FileTree | undefined) => {
    if (!tree) return;
    for (const entry of Object.values(tree)) {
      hashes.add(entry.sha256);
    }
  };
  if (artifact.kind === "inception") addTree(artifact.initial_tree);
  else if (artifact.kind === "commit" || artifact.kind === "stage") {
    addTree(artifact.tree);
  } else if (artifact.kind === "promote") {
    addTree(artifact.tree);
  }
  return hashes;
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function resultToHttpResponse<T>(
  result: Result<T, BedstoneError>,
  okStatus = 200,
): Response {
  if (!result.ok) {
    return jsonResponse(result, bedstoneErrorToHttpStatus(result.error));
  }
  return jsonResponse(result, okStatus);
}

function decodeBase64UrlBlobMap(
  raw: Record<string, string> | undefined,
): Result<Record<string, Uint8Array> | undefined, BedstoneError> {
  if (!raw) return ok(undefined);
  const out: Record<string, Uint8Array> = {};
  for (const [sha, b64u] of Object.entries(raw)) {
    const normalized = b64u.replace(/-/g, "+").replace(/_/g, "/");
    const pad =
      normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
    try {
      const bin = atob(normalized + pad);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
      out[sha] = bytes;
    } catch {
      return err({
        code: "InvalidManifest",
        message: `Invalid base64url blob payload for ${sha}`,
        path: `blobs.${sha}`,
      });
    }
  }
  return ok(out);
}

/**
 * BedstoneDO — One SQLite-backed Durable Object per cryptographic artifact repository.
 *
 * Enforces:
 * - Authoritative append-only `artifacts` + `inline_blobs` tables
 * - Rebuildable derived projections (`refs`, `files`, `stages`, `tickets`, `notes`, `alerts`, `approvals`, `policy_state`, `search_fts`)
 * - Strict Async / Sync Transaction Seam (all crypto + R2 I/O completes before `ctx.storage.transactionSync`)
 * - R2 > 64 KiB blob spillover with SHA-256 verification on read
 * - Scoped capability token verification on every entrypoint in addition to manifest cryptography
 * - Alarm-driven `gcStages()` and transactional Claim-Check `event_outbox`
 */
export class BedstoneDO extends DurableObject<BedstoneEnv> {
  private readonly sql: SqlStorage;
  private readonly cryptoPort = createWebCryptoPort();
  private clockPort: ClockPort = createSystemClock();
  private customOutboxEmitter: BedstoneOutboxEmitter | null = null;
  private customTokenVerifierConfig: CapabilityTokenVerifierConfig | null = null;

  constructor(ctx: DurableObjectState, env: BedstoneEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    initializeSchema(this.sql);
  }

  /** Plugs in a host callback emitter for draining `event_outbox` without needing `CF_API_TOKEN`. */
  setOutboxEmitter(emitter: BedstoneOutboxEmitter | null): void {
    this.customOutboxEmitter = emitter;
  }

  /** Configures a custom capability token verifier (e.g., Ed25519 public key or multi-key resolver). */
  setTokenVerifierConfig(config: CapabilityTokenVerifierConfig | null): void {
    this.customTokenVerifierConfig = config;
  }

  /** Injects a host clock used for live ingestion V4 [notBefore, notAfter] checks, token expiry, and GC. */
  setClock(clock: ClockPort): void {
    this.clockPort = clock;
  }

  private resolveNowMs(overrideNowMs?: number): number {
    return overrideNowMs ?? this.clockPort.now();
  }

  private getTokenVerifierConfig(): CapabilityTokenVerifierConfig | null {
    if (this.customTokenVerifierConfig) {
      return this.customTokenVerifierConfig;
    }
    const hmacSecret = this.env.BEDSTONE_TOKEN_HMAC_SECRET;
    const ed25519PublicKey = this.env.BEDSTONE_TOKEN_ED25519_PUBLIC_KEY;
    if (hmacSecret || ed25519PublicKey) {
      return {
        ...(hmacSecret ? { hmacSecret } : {}),
        ...(ed25519PublicKey ? { ed25519PublicKey } : {}),
      };
    }
    return null;
  }

  private isTokenRequired(): boolean {
    if (this.env.BEDSTONE_REQUIRE_TOKENS === "false") {
      return false;
    }
    if (this.env.BEDSTONE_REQUIRE_TOKENS === "true") {
      return true;
    }
    return this.getTokenVerifierConfig() !== null;
  }

  private getInitializedBedstoneIdSync(): string | null {
    const first = this.sql
      .exec<{ digest: string }>(
        "SELECT digest FROM artifacts ORDER BY seq ASC LIMIT 1",
      )
      .toArray()[0];
    return first ? formatBedstoneId(first.digest) : null;
  }

  private async authorize(params: {
    readonly token?: string;
    readonly requiredScope: CapabilityScope | readonly CapabilityScope[];
    readonly expectedBedstoneId?: string;
    readonly nowMs?: number;
  }): Promise<Result<void, BedstoneError>> {
    const required = this.isTokenRequired();
    if (!required && params.token === undefined) {
      return ok(undefined);
    }
    if (!params.token) {
      return err({
        code: "InsufficientRole",
        message: "Missing scoped capability token",
      });
    }
    const config = this.getTokenVerifierConfig();
    if (!config) {
      return err({
        code: "BindingMismatch",
        message: "Capability token verification keys are not configured",
        field: "capability_token",
      });
    }
    const res = await verifyCapabilityToken(params.token, config, {
      expectedBedstoneId: params.expectedBedstoneId,
      requiredScope: params.requiredScope,
      nowMs: this.resolveNowMs(params.nowMs),
    });
    if (!res.ok) return res;
    return ok(undefined);
  }

  private readAllArtifactRowsSync(): StoredArtifactRow[] {
    return this.sql
      .exec<{
        seq: number;
        digest: string;
        kind: string;
        parent_digests: string;
        raw_json: string;
        created_at: number;
      }>(
        "SELECT seq, digest, kind, parent_digests, raw_json, created_at FROM artifacts ORDER BY seq ASC",
      )
      .toArray();
  }

  private reconstructVerifiedStateFromLogSync(
    rows: readonly StoredArtifactRow[],
  ): Result<VerifiedRepoState | null, BedstoneError> {
    if (rows.length === 0) {
      return ok(null);
    }
    const entries: VerifiedArtifactEntry[] = [];
    const artifactByDigest: Record<string, VerifiedArtifactEntry> = {};

    for (const row of rows) {
      const parsedRes = parseStrictCanonicalJson(row.raw_json);
      if (!parsedRes.ok) {
        return err({
          code: "DigestMismatch",
          message: `Authoritative artifact row seq=${row.seq} has corrupted raw_json: ${parsedRes.error.message}`,
          target: `artifacts:${row.seq}`,
        });
      }
      const valRes = validateSignedArtifact(parsedRes.value);
      if (!valRes.ok) {
        return valRes;
      }
      const verifiedSigners = Array.from(
        new Set(valRes.value.signatures.map((s) => s.signer_id)),
      );
      const entry: VerifiedArtifactEntry = {
        seq: row.seq,
        digest: row.digest,
        artifact: valRes.value,
        verifiedSigners,
      };
      entries.push(entry);
      artifactByDigest[row.digest] = entry;
    }

    const reducedRes = reduceProjections(entries);
    if (!reducedRes.ok) {
      return reducedRes;
    }

    return ok({
      ...reducedRes.value,
      inceptionDigest: entries[0]!.digest,
      artifacts: entries,
      artifactByDigest,
    });
  }

  private async scheduleNextStageAlarm(): Promise<number | null> {
    const row = this.sql
      .exec<{ next_expiry: number | null }>(
        "SELECT MIN(created_at + ttl_ms) AS next_expiry FROM stages WHERE status = 'open' AND ttl_ms IS NOT NULL",
      )
      .toArray()[0];
    const nextExpiry = row?.next_expiry ?? null;
    if (nextExpiry !== null) {
      await this.ctx.storage.setAlarm(nextExpiry);
    } else {
      await this.ctx.storage.deleteAlarm();
    }
    return nextExpiry;
  }

  /** Initializes a repository with its root `inception` artifact. */
  async inception(
    req: InceptionRequest,
  ): Promise<Result<SubmitArtifactResponse, BedstoneError>> {
    return this.submitArtifact({
      artifact: req.artifact,
      rawJson: req.rawJson,
      blobs: req.blobs,
      token: req.token,
      nowMs: req.nowMs,
    });
  }

  /**
   * Submits and verifies any of the 9 Bedstone artifact kinds.
   * Performs ALL async work (capability token verify, R2 spillover writes, SHA-256 checks,
   * and WebCrypto V0-V6 verification via @bedstone/core) BEFORE opening `ctx.storage.transactionSync`.
   */
  async submitArtifact(
    req: SubmitArtifactRequest,
  ): Promise<Result<SubmitArtifactResponse, BedstoneError>> {
    let candidate: unknown = req.artifact;
    if (req.rawJson !== undefined) {
      const parsedRes = parseStrictCanonicalJson(req.rawJson);
      if (!parsedRes.ok) return parsedRes;
      candidate = parsedRes.value;
    }
    const valRes = validateSignedArtifact(candidate);
    if (!valRes.ok) return valRes;
    const artifact = valRes.value;

    const canonicalRes = canonicalizeJcs(artifact);
    if (!canonicalRes.ok) return canonicalRes;
    const canonicalJson = canonicalRes.value;

    const digestRes = await digestManifest(
      artifact as unknown as Record<string, unknown>,
      this.cryptoPort,
    );
    if (!digestRes.ok) return digestRes;
    const artifactDigest = digestRes.value;

    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    const targetBedstoneId =
      artifact.kind === "inception"
        ? formatBedstoneId(artifactDigest)
        : existingBedstoneId ?? artifact.bedstone_id;

    const authRes = await this.authorize({
      token: req.token,
      requiredScope: requiredScopeForArtifactKind(artifact.kind),
      expectedBedstoneId: targetBedstoneId,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    const overlayBlobs = new Map<string, Uint8Array>();
    const inlineBlobsToCommit = new Map<string, Uint8Array>();
    if (req.blobs) {
      for (const [claimedSha, rawBytes] of Object.entries(req.blobs)) {
        const bytes =
          rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
        const putRes = await storeBlob({
          sql: this.sql,
          bucket: this.env.BEDSTONE_BLOBS,
          bytes,
          bedstoneId: targetBedstoneId,
          expectedSha256: claimedSha,
          crypto: this.cryptoPort,
          deferInlineWrite: true,
        });
        if (!putRes.ok) return putRes;
        overlayBlobs.set(putRes.value.sha256, bytes);
        if (putRes.value.storage === "inline") {
          inlineBlobsToCommit.set(putRes.value.sha256, bytes);
        }
      }
    }

    const existingRows = this.readAllArtifactRowsSync();
    const prevStateRes = this.reconstructVerifiedStateFromLogSync(existingRows);
    if (!prevStateRes.ok) return prevStateRes;
    const prevState = prevStateRes.value;

    const fetchedBlobsCache = new Map<string, Uint8Array>(overlayBlobs);
    const blobPort = createDoBlobStorePort({
      sql: this.sql,
      bucket: this.env.BEDSTONE_BLOBS,
      bedstoneId: targetBedstoneId,
      overlay: overlayBlobs,
      cache: fetchedBlobsCache,
    });

    const clock =
      req.nowMs !== undefined
        ? createFixedClock(req.nowMs)
        : this.clockPort;

    const liveClockEnabled = req.enforceClockWindow !== false;
    const requireActivePolicyHead = req.requireActivePolicyHead ?? true;
    const verifyRes = await verifyArtifact(
      {
        rawJson: canonicalJson,
        expectedDigest: artifactDigest,
        state: prevState,
        expectedBedstoneId: existingBedstoneId ?? targetBedstoneId,
        expectedPolicyRef: req.expectedPolicyRef,
      },
      {
        ports: {
          blobs: blobPort,
          clock,
          crypto: this.cryptoPort,
        },
        mode: liveClockEnabled ? "live" : "offline",
        verifyBlobs: true,
        enforceClockWindow: liveClockEnabled,
        requireActivePolicyHead,
        expectedOrigin: this.env.BEDSTONE_EXPECTED_ORIGIN,
      },
    );
    if (!verifyRes.ok) {
      return verifyRes;
    }

    const { entry, state: nextState } = verifyRes.value;

    const targetRef =
      "ref" in artifact
        ? artifact.ref
        : artifact.kind === "inception"
          ? "main"
          : undefined;
    if (targetRef !== undefined) {
      const refTree = nextState.trees[targetRef];
      if (refTree) {
        for (const fileEntry of Object.values(refTree)) {
          if (!fetchedBlobsCache.has(fileEntry.sha256)) {
            await blobPort.get(fileEntry.sha256);
          }
        }
      }
    }

    const txResult = this.ctx.storage.transactionSync(
      (): Result<SubmitArtifactResponse, BedstoneError> => {
        if (artifact.kind === "inception") {
          const cnt =
            this.sql
              .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts")
              .toArray()[0]?.cnt ?? 0;
          if (cnt > 0) {
            return err({
              code: "BindingMismatch",
              message:
                "Cannot append an inception artifact to an already initialized repository",
              artifactDigest,
              field: "kind",
            });
          }
        } else {
          const dup = this.sql
            .exec<{ found: number }>(
              "SELECT 1 AS found FROM artifacts WHERE digest = ? LIMIT 1",
              artifactDigest,
            )
            .toArray()[0];
          if (dup) {
            return err({
              code: "BindingMismatch",
              message: `Artifact "${artifactDigest}" already exists in repository`,
              artifactDigest,
              field: "digest",
            });
          }

          for (const parentDigest of artifact.parents) {
            const pRow = this.sql
              .exec<{ found: number }>(
                "SELECT 1 AS found FROM artifacts WHERE digest = ? LIMIT 1",
                parentDigest,
              )
              .toArray()[0];
            if (!pRow) {
              return err({
                code: "BindingMismatch",
                message: `Parent artifact "${parentDigest}" does not exist in repository`,
                artifactDigest,
                field: "parents",
                actual: parentDigest,
              });
            }
          }

          if (
            requireActivePolicyHead &&
            (artifact.kind === "stage" ||
              artifact.kind === "ticket_delta" ||
              artifact.kind === "note" ||
              artifact.kind === "alert" ||
              artifact.kind === "approval")
          ) {
            const activePolicyRow = this.sql
              .exec<{ active_policy_digest: string }>(
                "SELECT active_policy_digest FROM policy_state WHERE id = 1",
              )
              .toArray()[0];
            if (
              activePolicyRow &&
              activePolicyRow.active_policy_digest !== artifact.policy_ref
            ) {
              return err({
                code: "BindingMismatch",
                message: `Active policy head moved concurrently to "${activePolicyRow.active_policy_digest}", artifact policy_ref is "${artifact.policy_ref}"`,
                artifactDigest,
                field: "policy_ref",
                expected: activePolicyRow.active_policy_digest,
                actual: artifact.policy_ref,
              });
            }
          }

          if (
            artifact.kind === "policy" ||
            artifact.kind === "commit" ||
            artifact.kind === "promote"
          ) {
            const firstParent = artifact.parents[0]!;
            const headRow = this.sql
              .exec<{ head_digest: string }>(
                "SELECT head_digest FROM refs WHERE ref = ?",
                artifact.ref,
              )
              .toArray()[0];
            if (headRow && headRow.head_digest !== firstParent) {
              return err({
                code: "HeadMismatch",
                message: `Ref "${artifact.ref}" head moved concurrently to "${headRow.head_digest}", cannot advance from "${firstParent}"`,
                artifactDigest,
                ref: artifact.ref,
                expectedHead: headRow.head_digest,
                actualParent: firstParent,
              });
            }

            if (artifact.kind === "promote") {
              const stageRow = this.sql
                .exec<{ status: string; base_commit: string }>(
                  "SELECT status, base_commit FROM stages WHERE digest = ?",
                  artifact.stage_digest,
                )
                .toArray()[0];
              if (!stageRow) {
                return err({
                  code: "BindingMismatch",
                  message: `Stage "${artifact.stage_digest}" no longer exists`,
                  artifactDigest,
                  field: "stage_digest",
                  actual: artifact.stage_digest,
                });
              }
              if (
                artifact.parents.length === 1 &&
                headRow &&
                stageRow.base_commit !== headRow.head_digest
              ) {
                return err({
                  code: "HeadMismatch",
                  message: `Stage base_commit "${stageRow.base_commit}" does not match current head "${headRow.head_digest}"`,
                  artifactDigest,
                  ref: artifact.ref,
                  expectedHead: headRow.head_digest,
                  actualParent: stageRow.base_commit,
                });
              }
            }
          }
        }

        for (const [sha, bytes] of inlineBlobsToCommit.entries()) {
          writeInlineBlobSync(this.sql, sha, bytes);
        }

        this.sql.exec(
          "INSERT INTO artifacts (digest, kind, parent_digests, raw_json, created_at) VALUES (?, ?, ?, ?, ?)",
          artifactDigest,
          artifact.kind,
          JSON.stringify(artifact.kind === "inception" ? [] : artifact.parents),
          canonicalJson,
          clock.now(),
        );
        const seq =
          this.sql
            .exec<{ seq: number }>("SELECT last_insert_rowid() AS seq")
            .toArray()[0]?.seq ?? entry.seq;

        const committedEntry: VerifiedArtifactEntry = {
          ...entry,
          seq,
        };

        applyVerifiedArtifactSync(
          this.sql,
          committedEntry,
          nextState,
          fetchedBlobsCache,
        );

        const event = buildClaimCheckEvent({
          bedstoneId: nextState.bedstoneId,
          seq,
          digest: artifactDigest,
          artifact,
          actorKeyId: entry.verifiedSigners[0]!,
        });
        this.sql.exec(
          "INSERT INTO event_outbox (bedstone_id, seq, digest, kind, ref, actor_key_id, summary, occurred_at, delivered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)",
          event.bedstoneId,
          event.seq,
          event.digest,
          event.kind,
          event.ref ?? null,
          event.actorKeyId,
          event.summary,
          event.occurredAt,
        );

        return ok({
          seq,
          digest: artifactDigest,
          bedstoneId: nextState.bedstoneId,
          kind: artifact.kind,
          ...(event.ref !== undefined ? { ref: event.ref } : {}),
          verifiedSigners: entry.verifiedSigners,
          event,
        });
      },
    );

    if (!txResult.ok) {
      return txResult;
    }

    if (artifact.kind === "stage" && artifact.ttl_ms !== undefined) {
      await this.scheduleNextStageAlarm();
    }

    return txResult;
  }

  /** Stores a content-addressed blob: <= 64 KiB inline in SQLite, > 64 KiB in R2. */
  async putBlob(
    req: PutBlobRequest,
  ): Promise<Result<PutBlobResponse, BedstoneError>> {
    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    const targetBedstoneId = existingBedstoneId ?? req.bedstoneId ?? null;

    const authRes = await this.authorize({
      token: req.token,
      requiredScope: ["stage", "append", "promote"],
      expectedBedstoneId: targetBedstoneId ?? undefined,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    const bytes =
      req.bytes instanceof Uint8Array ? req.bytes : new Uint8Array(req.bytes);
    return storeBlob({
      sql: this.sql,
      bucket: this.env.BEDSTONE_BLOBS,
      bytes,
      bedstoneId: targetBedstoneId,
      expectedSha256: req.expectedSha256,
      crypto: this.cryptoPort,
    });
  }

  /** Reads a content-addressed blob from SQLite or R2, verifying SHA-256 on fetch. */
  async getBlob(
    req: GetBlobRequest,
  ): Promise<Result<GetBlobResponse | null, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    const fetched = await fetchVerifiedBlob({
      sql: this.sql,
      bucket: this.env.BEDSTONE_BLOBS,
      bedstoneId,
      sha256: req.sha256,
      crypto: this.cryptoPort,
    });
    if (!fetched.ok) return fetched;
    if (fetched.value === null) return ok(null);

    return ok({
      sha256: req.sha256,
      size: fetched.value.bytes.byteLength,
      bytes: fetched.value.bytes,
      storage: fetched.value.storage,
    });
  }

  /** Returns current derived repository projection state. */
  async getState(
    req: ReadRequest = {},
  ): Promise<Result<RepoStateResponse, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    return readRepoStateResponseSync(this.sql);
  }

  /** Returns a file entry (and optional digest-verified bytes) for a path on a ref. */
  async getFile(
    req: GetFileRequest,
  ): Promise<Result<GetFileResponse | null, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    const ref = req.ref ?? "main";
    const row = this.sql
      .exec<{ sha256: string; size: number; mode: string }>(
        "SELECT sha256, size, mode FROM files WHERE ref = ? AND path = ?",
        ref,
        req.path,
      )
      .toArray()[0];
    if (!row) {
      return ok(null);
    }

    if (req.includeContent === false) {
      return ok({
        ref,
        path: req.path,
        entry: { sha256: row.sha256, size: row.size, mode: row.mode },
      });
    }

    const blobRes = await fetchVerifiedBlob({
      sql: this.sql,
      bucket: this.env.BEDSTONE_BLOBS,
      bedstoneId,
      sha256: row.sha256,
      crypto: this.cryptoPort,
    });
    if (!blobRes.ok) return blobRes;
    if (blobRes.value === null) {
      return err({
        code: "DigestMismatch",
        message: `Missing blob ${row.sha256} for file "${req.path}" on ref "${ref}"`,
        expected: row.sha256,
        target: `file:${ref}:${req.path}`,
      });
    }
    if (blobRes.value.bytes.byteLength !== row.size) {
      return err({
        code: "DigestMismatch",
        message: `Size mismatch for file "${req.path}": expected ${row.size}, got ${blobRes.value.bytes.byteLength}`,
        expected: String(row.size),
        actual: String(blobRes.value.bytes.byteLength),
        target: `file:${ref}:${req.path}`,
      });
    }

    return ok({
      ref,
      path: req.path,
      entry: { sha256: row.sha256, size: row.size, mode: row.mode },
      storage: blobRes.value.storage,
      bytes: blobRes.value.bytes,
    });
  }

  /** Executes a full-text FTS5 query across indexed files, tickets, notes, alerts, and stages. */
  async search(
    req: SearchRequest,
  ): Promise<Result<SearchResponse, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    return querySearchFtsSync(this.sql, req);
  }

  /**
   * Verifies the entire repository asynchronously from `artifacts` + blobs via @bedstone/core,
   * detects divergence in derived tables + `search_fts`, and atomically drops + rebuilds
   * all derived tables inside a single `ctx.storage.transactionSync(...)`.
   * Fails closed on any corruption in `artifacts` or blobs.
   */
  async verifyAndRebuild(
    req: AdminRequest = {},
  ): Promise<Result<VerifyAndRebuildResult, BedstoneError>> {
    const rows = this.readAllArtifactRowsSync();
    const bedstoneId =
      rows.length > 0 ? formatBedstoneId(rows[0]!.digest) : undefined;

    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      expectedBedstoneId: bedstoneId,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    if (rows.length === 0) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }

    for (const row of rows) {
      const parsed = parseStrictCanonicalJson(row.raw_json);
      if (!parsed.ok) {
        return err({
          code: "DigestMismatch",
          message: `Corrupted authoritative raw_json at seq=${row.seq}: ${parsed.error.message}`,
          expected: row.digest,
          target: `artifacts:${row.seq}:raw_json`,
        });
      }
    }

    const expectedBedstoneId = formatBedstoneId(rows[0]!.digest);
    const fetchedBlobsCache = new Map<string, Uint8Array>();
    const blobPort = createDoBlobStorePort({
      sql: this.sql,
      bucket: this.env.BEDSTONE_BLOBS,
      bedstoneId: expectedBedstoneId,
      cache: fetchedBlobsCache,
    });

    const verifiedRes = await verifyRepository(
      {
        expectedBedstoneId,
        artifacts: rows.map((r) => ({
          rawJson: r.raw_json,
          expectedDigest: r.digest,
        })),
      },
      {
        ports: {
          blobs: blobPort,
          crypto: this.cryptoPort,
        },
        mode: "offline",
        verifyBlobs: true,
      },
    );
    if (!verifiedRes.ok) {
      return verifiedRes;
    }

    const verifiedState = verifiedRes.value;

    for (const tree of Object.values(verifiedState.trees)) {
      for (const entry of Object.values(tree)) {
        if (!fetchedBlobsCache.has(entry.sha256)) {
          await blobPort.get(entry.sha256);
        }
      }
    }

    const divergentFields = this.ctx.storage.transactionSync(() => {
      const divergent = detectProjectionDivergenceSync(
        this.sql,
        verifiedState,
        fetchedBlobsCache,
      );
      rebuildDerivedProjectionsSync(this.sql, verifiedState, fetchedBlobsCache);
      return divergent;
    });

    return ok({
      bedstoneId: verifiedState.bedstoneId,
      artifactCount: verifiedState.artifacts.length,
      divergenceDetected: divergentFields.length > 0,
      divergentFields,
      rebuilt: true,
      state: verifiedState,
    });
  }

  /**
   * Alarm-driven and explicitly callable GC for expired, rejected, or superseded stages
   * and their unreferenced staged blobs (both inline SQLite and R2).
   */
  async gcStages(
    req: GcStagesRequest = {},
  ): Promise<Result<GcStagesResult, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      expectedBedstoneId: bedstoneId ?? undefined,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    return this.gcStagesInternal(this.resolveNowMs(req.nowMs));
  }

  override async alarm(): Promise<void> {
    await this.gcStagesInternal(this.clockPort.now());
  }

  private async gcStagesInternal(
    nowMs: number,
  ): Promise<Result<GcStagesResult, BedstoneError>> {
    const plan = this.ctx.storage.transactionSync(() => {
      const bedstoneId = this.getInitializedBedstoneIdSync();
      if (!bedstoneId) {
        return {
          bedstoneId: null as string | null,
          deletedStages: [] as string[],
          deletedInlineBlobs: [] as string[],
          r2CandidateBlobs: [] as string[],
        };
      }

      const stageRows = this.sql
        .exec<{
          digest: string;
          tree_json: string;
          created_at: number;
          ttl_ms: number | null;
          status: string;
        }>("SELECT digest, tree_json, created_at, ttl_ms, status FROM stages")
        .toArray();

      const rejectedRows = this.sql
        .exec<{ target_digest: string }>(
          "SELECT DISTINCT target_digest FROM approvals WHERE decision = 'rejected'",
        )
        .toArray();
      const rejectedTargets = new Set(rejectedRows.map((r) => r.target_digest));

      const eligibleStageDigests = new Set<string>();
      for (const s of stageRows) {
        if (s.status === "promoted") continue;
        const isSuperseded = s.status === "superseded";
        const isExpired =
          s.status === "open" &&
          s.ttl_ms !== null &&
          s.created_at + s.ttl_ms <= nowMs;
        const isRejected = s.status === "open" && rejectedTargets.has(s.digest);
        if (isSuperseded || isExpired || isRejected) {
          eligibleStageDigests.add(s.digest);
        }
      }

      if (eligibleStageDigests.size === 0) {
        return {
          bedstoneId,
          deletedStages: [] as string[],
          deletedInlineBlobs: [] as string[],
          r2CandidateBlobs: [] as string[],
        };
      }

      const allArtifacts = this.readAllArtifactRowsSync();
      const protectedDigests = new Set<string>();
      const parsedArtifactsByDigest = new Map<string, SignedArtifact>();

      for (const row of allArtifacts) {
        const parsed = JSON.parse(row.raw_json) as SignedArtifact;
        parsedArtifactsByDigest.set(row.digest, parsed);
        if (eligibleStageDigests.has(row.digest)) continue;
        if (parsed.kind !== "inception") {
          for (const p of parsed.parents) {
            protectedDigests.add(p);
          }
        }
        if (parsed.kind === "promote") {
          protectedDigests.add(parsed.stage_digest);
        }
      }

      const deletedStages: string[] = [];
      for (const d of eligibleStageDigests) {
        if (!protectedDigests.has(d)) {
          deletedStages.push(d);
        }
      }

      if (deletedStages.length === 0) {
        return {
          bedstoneId,
          deletedStages: [] as string[],
          deletedInlineBlobs: [] as string[],
          r2CandidateBlobs: [] as string[],
        };
      }

      const deletedSet = new Set(deletedStages);
      const stillReferencedBlobs = new Set<string>();
      const candidateBlobs = new Map<string, number>();

      for (const [digest, art] of parsedArtifactsByDigest.entries()) {
        if (deletedSet.has(digest)) {
          if (art.kind === "stage") {
            for (const entry of Object.values(art.tree)) {
              candidateBlobs.set(entry.sha256, entry.size);
            }
          }
        } else {
          for (const sha of collectArtifactTreeBlobHashes(art)) {
            stillReferencedBlobs.add(sha);
          }
        }
      }

      for (const f of this.sql
        .exec<{ sha256: string }>("SELECT DISTINCT sha256 FROM files")
        .toArray()) {
        stillReferencedBlobs.add(f.sha256);
      }

      const deletedInlineBlobs: string[] = [];
      const r2CandidateBlobs: string[] = [];

      for (const [sha, size] of candidateBlobs.entries()) {
        if (stillReferencedBlobs.has(sha)) continue;
        if (hasInlineBlobSync(this.sql, sha)) {
          this.sql.exec("DELETE FROM inline_blobs WHERE sha256 = ?", sha);
          deletedInlineBlobs.push(sha);
        } else if (size > INLINE_BLOB_MAX_BYTES) {
          r2CandidateBlobs.push(sha);
        } else {
          r2CandidateBlobs.push(sha);
        }
      }

      for (const digest of deletedStages) {
        this.sql.exec("DELETE FROM stages WHERE digest = ?", digest);
        this.sql.exec("DELETE FROM artifacts WHERE digest = ?", digest);
        this.sql.exec(
          "DELETE FROM search_fts WHERE entity_kind = 'stage' AND entity_id = ?",
          digest,
        );
      }

      const psRow = this.sql
        .exec<{
          policy_at_artifact_json: string;
          policy_digest_at_artifact_json: string;
        }>(
          "SELECT policy_at_artifact_json, policy_digest_at_artifact_json FROM policy_state WHERE id = 1",
        )
        .toArray()[0];
      if (psRow) {
        const policyMap = JSON.parse(psRow.policy_at_artifact_json) as Record<
          string,
          Policy
        >;
        const policyDigestMap = JSON.parse(
          psRow.policy_digest_at_artifact_json,
        ) as Record<string, string>;
        for (const digest of deletedStages) {
          delete policyMap[digest];
          delete policyDigestMap[digest];
        }
        this.sql.exec(
          "UPDATE policy_state SET policy_at_artifact_json = ?, policy_digest_at_artifact_json = ? WHERE id = 1",
          JSON.stringify(policyMap),
          JSON.stringify(policyDigestMap),
        );
      }

      return {
        bedstoneId,
        deletedStages,
        deletedInlineBlobs,
        r2CandidateBlobs,
      };
    });

    const deletedR2Blobs: string[] = [];
    if (plan.bedstoneId) {
      for (const sha of plan.r2CandidateBlobs) {
        const r2Key = formatR2BlobKey(plan.bedstoneId, sha);
        const head = await this.env.BEDSTONE_BLOBS.head(r2Key);
        if (head !== null) {
          await this.env.BEDSTONE_BLOBS.delete(r2Key);
          deletedR2Blobs.push(sha);
        }
      }
    }

    const nextAlarmAt = await this.scheduleNextStageAlarm();

    return ok({
      deletedStages: plan.deletedStages,
      deletedInlineBlobs: plan.deletedInlineBlobs,
      deletedR2Blobs,
      nextAlarmAt,
    });
  }

  /** Reads undelivered Claim-Check events from `event_outbox`. */
  async getPendingOutbox(
    req: ReadRequest = {},
  ): Promise<Result<readonly ClaimCheckEvent[], BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    const rows = this.sql
      .exec<OutboxRow>(
        "SELECT id, bedstone_id, seq, digest, kind, ref, actor_key_id, summary, occurred_at, delivered_at FROM event_outbox WHERE delivered_at IS NULL ORDER BY id ASC",
      )
      .toArray();
    return ok(rows.map(outboxRowToClaimCheck));
  }

  /** Drains undelivered Claim-Check events via Queue binding or pluggable host callback. */
  async drainOutbox(
    req: DrainOutboxRequest = {},
  ): Promise<Result<DrainOutboxResult, BedstoneError>> {
    const emitter: BedstoneOutboxEmitter | null =
      this.customOutboxEmitter ??
      (this.env.BEDSTONE_EVENTS
        ? createQueueOutboxEmitter(this.env.BEDSTONE_EVENTS)
        : null);
    return this.drainOutboxWithEmitter(emitter, req);
  }

  /** Drains undelivered Claim-Check events using an explicit host callback emitter. */
  async drainOutboxWithEmitter(
    emitter: BedstoneOutboxEmitter | null,
    req: DrainOutboxRequest = {},
  ): Promise<Result<DrainOutboxResult, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      expectedBedstoneId: bedstoneId ?? undefined,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    const limit = Math.min(Math.max(Math.trunc(req.limit ?? 100), 1), 1000);
    const rows = this.sql
      .exec<OutboxRow>(
        "SELECT id, bedstone_id, seq, digest, kind, ref, actor_key_id, summary, occurred_at, delivered_at FROM event_outbox WHERE delivered_at IS NULL ORDER BY id ASC LIMIT ?",
        limit,
      )
      .toArray();

    const deliveredEvents: ClaimCheckEvent[] = [];
    const deliveredAt = this.resolveNowMs(req.nowMs);

    for (const row of rows) {
      const event = outboxRowToClaimCheck(row);
      if (emitter) {
        await emitter.emit(event);
      }
      this.sql.exec(
        "UPDATE event_outbox SET delivered_at = ? WHERE id = ? AND delivered_at IS NULL",
        deliveredAt,
        row.id,
      );
      deliveredEvents.push(event);
    }

    const remainingCount =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NULL",
        )
        .toArray()[0]?.cnt ?? 0;

    return ok({
      deliveredCount: deliveredEvents.length,
      remainingCount,
      events: deliveredEvents,
    });
  }

  /** Exports a deterministic NDJSON bundle via @bedstone/core containing all artifacts and verified blobs. */
  async exportBundle(
    req: ReadRequest = {},
  ): Promise<Result<ExportBundleResponse, BedstoneError>> {
    const rows = this.readAllArtifactRowsSync();
    const bedstoneId =
      rows.length > 0 ? formatBedstoneId(rows[0]!.digest) : undefined;

    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      expectedBedstoneId: bedstoneId,
      nowMs: req.nowMs,
    });
    if (!authRes.ok) return authRes;

    if (rows.length === 0 || !bedstoneId) {
      return err({
        code: "InvalidManifest",
        message: "Cannot export bundle from an uninitialized repository",
      });
    }

    const artifacts: SignedArtifact[] = [];
    const referencedBlobHashes = new Set<string>();

    for (const row of rows) {
      const parsedRes = parseStrictCanonicalJson(row.raw_json);
      if (!parsedRes.ok) {
        return err({
          code: "DigestMismatch",
          message: `Corrupted raw_json in artifact seq=${row.seq}`,
          expected: row.digest,
          target: `artifacts:${row.seq}`,
        });
      }
      const valRes = validateSignedArtifact(parsedRes.value);
      if (!valRes.ok) return valRes;
      artifacts.push(valRes.value);
      for (const sha of collectArtifactTreeBlobHashes(valRes.value)) {
        referencedBlobHashes.add(sha);
      }
    }

    const verifiedBlobs = new Map<string, Uint8Array>();
    for (const sha of referencedBlobHashes) {
      const blobRes = await fetchVerifiedBlob({
        sql: this.sql,
        bucket: this.env.BEDSTONE_BLOBS,
        bedstoneId,
        sha256: sha,
        crypto: this.cryptoPort,
      });
      if (!blobRes.ok) return blobRes;
      if (blobRes.value === null) {
        return err({
          code: "DigestMismatch",
          message: `Missing referenced blob ${sha} during bundle export`,
          expected: sha,
          target: `blob:${sha}`,
        });
      }
      verifiedBlobs.set(sha, blobRes.value.bytes);
    }

    const bundleRes = await encodeBundle({
      artifacts,
      blobs: verifiedBlobs,
      crypto: this.cryptoPort,
    });
    if (!bundleRes.ok) return bundleRes;

    const bundleSha = await sha256Hex(bundleRes.value, this.cryptoPort);
    return ok({
      bedstoneId,
      ndjson: bundleRes.value,
      artifactCount: artifacts.length,
      blobCount: verifiedBlobs.size,
      sha256: bundleSha,
    });
  }

  /** HTTP fetch handler inside the Durable Object for RESTful Worker routing. */
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const token = extractBearerToken(request) ?? undefined;
    const method = request.method.toUpperCase();
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    try {
      if (method === "POST" && pathname === "/inception") {
        const body = (await request.json()) as {
          artifact?: unknown;
          rawJson?: string;
          blobs?: Record<string, string>;
        };
        const blobs = decodeBase64UrlBlobMap(body.blobs);
        if (!blobs.ok) return resultToHttpResponse(blobs);
        return resultToHttpResponse(
          await this.inception({
            artifact: body.artifact,
            rawJson: body.rawJson,
            blobs: blobs.value,
            token,
          }),
          201,
        );
      }

      if (method === "POST" && pathname === "/artifacts") {
        const body = (await request.json()) as {
          artifact?: unknown;
          manifest?: unknown;
          rawJson?: string;
          blobs?: Record<string, string>;
          enforceClockWindow?: boolean;
          requireActivePolicyHead?: boolean;
          expectedPolicyRef?: string;
        };
        const blobs = decodeBase64UrlBlobMap(body.blobs);
        if (!blobs.ok) return resultToHttpResponse(blobs);
        return resultToHttpResponse(
          await this.submitArtifact({
            artifact: body.artifact ?? body.manifest,
            rawJson: body.rawJson,
            blobs: blobs.value,
            enforceClockWindow: body.enforceClockWindow,
            requireActivePolicyHead: body.requireActivePolicyHead,
            expectedPolicyRef: body.expectedPolicyRef,
            token,
          }),
          201,
        );
      }

      if (method === "PUT" && pathname === "/blobs") {
        const bytes = new Uint8Array(await request.arrayBuffer());
        const expectedSha256 = url.searchParams.get("sha256") ?? undefined;
        const bedstoneId = url.searchParams.get("bedstoneId") ?? undefined;
        return resultToHttpResponse(
          await this.putBlob({
            bytes,
            expectedSha256,
            bedstoneId,
            token,
          }),
          201,
        );
      }

      if (method === "GET" && pathname.startsWith("/blobs/")) {
        const sha256 = decodeURIComponent(pathname.slice("/blobs/".length));
        const res = await this.getBlob({ sha256, token });
        if (!res.ok) return resultToHttpResponse(res);
        if (res.value === null) {
          return jsonResponse(
            { ok: false, error: { code: "InvalidManifest", message: "Blob not found" } },
            404,
          );
        }
        return new Response(res.value.bytes, {
          status: 200,
          headers: {
            "content-type": "application/octet-stream",
            "x-bedstone-sha256": res.value.sha256,
            "x-bedstone-storage": res.value.storage,
          },
        });
      }

      if (method === "GET" && pathname === "/state") {
        return resultToHttpResponse(await this.getState({ token }));
      }

      if (method === "GET" && pathname.startsWith("/files/")) {
        const filePath = decodeURIComponent(pathname.slice("/files/".length));
        const ref = url.searchParams.get("ref") ?? "main";
        const includeContent = url.searchParams.get("meta") !== "true";
        const res = await this.getFile({
          ref,
          path: filePath,
          includeContent,
          token,
        });
        if (!res.ok) return resultToHttpResponse(res);
        if (res.value === null) {
          return jsonResponse(
            { ok: false, error: { code: "InvalidManifest", message: "File not found" } },
            404,
          );
        }
        if (includeContent && res.value.bytes) {
          return new Response(res.value.bytes, {
            status: 200,
            headers: {
              "content-type": "application/octet-stream",
              "x-bedstone-sha256": res.value.entry.sha256,
              "x-bedstone-mode": res.value.entry.mode,
              ...(res.value.storage
                ? { "x-bedstone-storage": res.value.storage }
                : {}),
            },
          });
        }
        return jsonResponse(res, 200);
      }

      if (method === "GET" && pathname === "/search") {
        const q = url.searchParams.get("q") ?? "";
        const kindParam = url.searchParams.get("kind") as SearchEntityKind | null;
        const refParam = url.searchParams.get("ref") ?? undefined;
        const limitParam = url.searchParams.get("limit");
        const limit =
          limitParam !== null ? Number.parseInt(limitParam, 10) : undefined;
        return resultToHttpResponse(
          await this.search({
            query: q,
            ...(kindParam ? { kind: kindParam } : {}),
            ...(refParam ? { ref: refParam } : {}),
            ...(limit !== undefined && Number.isFinite(limit) ? { limit } : {}),
            token,
          }),
        );
      }

      if (method === "POST" && pathname === "/verify-and-rebuild") {
        return resultToHttpResponse(await this.verifyAndRebuild({ token }));
      }

      if (method === "POST" && pathname === "/gc-stages") {
        const nowParam = url.searchParams.get("nowMs");
        const nowMs =
          nowParam !== null ? Number.parseInt(nowParam, 10) : undefined;
        return resultToHttpResponse(
          await this.gcStages({
            ...(nowMs !== undefined && Number.isFinite(nowMs) ? { nowMs } : {}),
            token,
          }),
        );
      }

      if (method === "POST" && pathname === "/drain-outbox") {
        const limitParam = url.searchParams.get("limit");
        const limit =
          limitParam !== null ? Number.parseInt(limitParam, 10) : undefined;
        return resultToHttpResponse(
          await this.drainOutbox({
            ...(limit !== undefined && Number.isFinite(limit) ? { limit } : {}),
            token,
          }),
        );
      }

      if (method === "GET" && pathname === "/outbox") {
        return resultToHttpResponse(await this.getPendingOutbox({ token }));
      }

      if (method === "GET" && pathname === "/bundle") {
        const res = await this.exportBundle({ token });
        if (!res.ok) return resultToHttpResponse(res);
        return new Response(res.value.ndjson, {
          status: 200,
          headers: {
            "content-type": "application/x-ndjson; charset=utf-8",
            "x-bedstone-id": res.value.bedstoneId,
            "x-bedstone-bundle-sha256": res.value.sha256,
          },
        });
      }

      return jsonResponse(
        {
          ok: false,
          error: {
            code: "InvalidManifest",
            message: `Unknown route ${method} ${pathname}`,
          },
        },
        404,
      );
    } catch (e) {
      return jsonResponse(
        {
          ok: false,
          error: {
            code: "InvalidManifest",
            message: `Invalid request payload: ${String(e)}`,
          },
        },
        400,
      );
    }
  }
}
