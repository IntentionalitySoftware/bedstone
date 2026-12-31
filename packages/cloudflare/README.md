# `@bedstone/cloudflare`

Cloudflare Workers & Durable Objects (SQLite + FTS5) and R2 adapter, scoped capability tokens, atomic checkpoint signing, and transactional Claim-Check outbox emitter for [Bedstone](https://bedstone.dev).

## Install

```bash
npm install @bedstone/cloudflare @bedstone/core
# or
pnpm add @bedstone/cloudflare @bedstone/core
```

## Highlights

- **`BedstoneDO` (one SQLite Durable Object per repository):**
  - Authoritative tables: `artifacts` and `inline_blobs` (`<= 256 KiB` by default, configurable `4 KiB`–`1 MiB` via `inlineBlobMaxBytes`).
  - R2 spillover at `blobs/<bedstone_id>/<sha256>` for blobs `> inlineBlobMaxBytes` (default `256 KiB`) with bounded parallel R2 I/O (`c = 6`) and fail-closed `DigestMismatch` verification on fetch.
  - Rebuildable derived projections: `refs`, `files`, `stages`, `tickets`, `notes`, `alerts`, `approvals`, `policy_state`, and `search_fts` (SQLite FTS5).
  - Strict Async / Sync Transaction Seam: R2 I/O, SHA-256 verification, capability token verification, and `@bedstone/core` V0–V7 WebCrypto checks complete before opening `ctx.storage.transactionSync(...)`.
  - Partial-hydration HTTP endpoints with `ETag` / `304 Not Modified`: `GET /refs`, `GET /files`, `GET /files/:path`, `GET /history`, `GET /diff`, `GET /search`, `GET /stages/:digest/gates`, `GET /checkpoint`, `GET /bundle`, authenticated `GET /resources` / `GET /health`, and separately authorized `GET /telemetry/proposal-activity` (`DELETE /telemetry/proposal-activity`).
  - `verifyAndRebuild()` verifies the authoritative artifact log and blobs via `@bedstone/core`, reports projection divergence, and atomically rebuilds all derived tables and FTS5 (using O(1) `search_fts_keys` rowid cleanup).
  - Alarm-driven, indexed O(1) `stages(status, protected_count, expires_at)` and `SQLITE_FULL`-safe `gcStages()` removes only unpromoted `stage` artifacts that are expired, rejected, superseded, or have no TTL and a revoked author (freeing heavy rows before recording replay-blocking tombstones), unreferenced blobs, and expired delivered outbox rows while preserving promoted stages permanently.
  - Stage expiry in GC is `min(signed_at, ingested_at) + ttl_ms`, which stops an author from extending a stage's life with a future `signed_at`. The portable rule that verification and `explain` use is `signed_at + ttl_ms`. The host can therefore collect a future-dated stage before `explain` reports it as `expired`.
  - Whether a stage is rejected comes from the same `@bedstone/core` evaluator that promotion, `GET /stages/:digest/gates`, and `explain` use.
  - Configurable host resource management & admission control (`BedstoneResourceLimits`, 4-band hysteresis storage protection with `recoveryReserveBytes`, per-repo/signer/issuer rate & open-stage fairness quotas, streaming ingress body bounds, R2 upload/orphan budgets, outbox retention bounds, and optional Worker `BEDSTONE_RATE_LIMITER`) returning typed `PayloadTooLarge` (413), `RateLimited` (429), and `CapacityExceeded` (507, or 408 for a stalled request body and 503 for an R2 outage) errors strictly distinct from protocol verification failures.
  - Bounded, separately authorized observer telemetry (`GET /telemetry/proposal-activity`, `getProposalActivity()`, `purgeTelemetry()`, and optional deduplicated `onTelemetryThreshold` hook): expiring time buckets (`telemetryWindowSeconds`, `maxTelemetryWindows`), capped per-window cardinality setting `partial: true`, grouping by `(targetRef, baseCommit, policyDigest, treeDigest)`, strict separation of `preAuthRefusals` from verified activity, and zero sensitive content—strictly outside signed history, bundles, checkpoints, projections, and portable `explain`.
  - `exportBundle()` produces a deterministic NDJSON bundle verifiable completely offline.
  - Checkpoint signing keeps an isolate-warm list of permanent non-branch digests, so a warm checkpointed write reads zero historical `artifacts` rows. The first checkpointed write after a cold start still scans the log once, and hashing the digest list remains linear in its length because the signed `permanent_non_branch_digest` format is unchanged.
- **Scoped Capability Tokens (`@bedstone/cloudflare/tokens`):**
  - Short-lived `hs256` and `ed25519` bearer tokens with no 60-second TTL floor.
  - Strictly scoped to `{ bedstoneId, scopes: ("read" | "stage" | "append" | "promote" | "telemetry")[], keyId, expiresAt }`, and optionally to one `repoKey`.
  - `telemetry` is strictly isolated: `read`/`stage`/`append`/`promote` tokens cannot read or purge telemetry (`403 InsufficientRole`), and `telemetry`-only tokens cannot access repository files, bundles, blobs, or writes (`403 InsufficientRole`).
  - Enforced on every DO entrypoint in addition to `@bedstone/core` manifest cryptography.
- **Transactional Claim-Check Outbox:**
  - Atomic `event_outbox` rows drained idempotently via Cloudflare Queue binding (`BEDSTONE_EVENTS`) or a pluggable host callback.
  - `drainOutbox({ deadLetters: "retry" | "discard" })`, or `POST /drain-outbox?deadLetters=`, delivers or deletes events that ran out of delivery attempts.

## Quickstart

### Worker Entrypoint

```ts
import { BedstoneDO, createBedstoneWorker } from "@bedstone/cloudflare/worker";

export { BedstoneDO };
export default createBedstoneWorker();
```

### `wrangler.toml`

```toml
name = "bedstone-worker"
main = "src/worker.ts"
compatibility_date = "2025-05-01"

[[durable_objects.bindings]]
name = "BEDSTONE_DO"
class_name = "BedstoneDO"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["BedstoneDO"]

[[r2_buckets]]
binding = "BEDSTONE_BLOBS"
bucket_name = "bedstone-blobs"

[[queues.producers]]
binding = "BEDSTONE_EVENTS"
queue = "bedstone-events"
```

### Faster Large-Blob Reads

**Place R2 near your callers.** Blobs over `inlineBlobMaxBytes` live in R2, and the bucket location is fixed when the bucket is created. Pass a [location hint](https://developers.cloudflare.com/r2/reference/data-location/) (`wnam`, `enam`, `weur`, `eeur`, `apac`, `oc`); it is best-effort, so confirm the result with `wrangler r2 bucket info`:

```bash
wrangler r2 bucket create bedstone-blobs --location enam
```

**Turn on the edge blob cache (optional, off by default).** Repeat reads of R2-backed blobs are served from the Worker's colo-local Cache API:

```ts
export default createBedstoneWorker({ edgeBlobCache: true });
```

Or set `BEDSTONE_EDGE_BLOB_CACHE = "true"` in `[vars]`; the option wins when both are set.

- The Durable Object authorizes every `GET /blobs/:sha256` and `GET /files/:path` and resolves the current digest before the cache is consulted, so expired, wrong-repository, and wrong-scope tokens are refused even when the blob is cached, and a changed path serves its new content immediately.
- Bytes are SHA-256 verified before they are cached under an internal key scoped to the repository. Hits check length but do not re-hash, so treat other Workers with access to the same zone's cache as trusted.
- Only blobs on a current ref or awaiting commit are eligible. Inline, stage-only, historical, and garbage-collected blobs take the normal path.
- Responses carry `x-bedstone-edge-cache: hit | miss`. The cache is per data center, best-effort, and Cloudflare documents it as functional on custom domains.

### Resource Limits

Set `BEDSTONE_RESOURCE_LIMITS` to a JSON object of `BedstoneResourceLimits` fields, or pass `createBedstoneWorker({ resourceLimits })`, which wins field by field:

```toml
[vars]
BEDSTONE_RESOURCE_LIMITS = '{"inlineBlobMaxBytes":262144,"maxOpenStagesPerRepo":500}'
```

`BEDSTONE_RESOURCE_LIMITS` fails closed. Invalid JSON, an unknown key, or a value of the wrong type (such as a number written as a string) makes every `/repos/*` request return `500` with `field: "BEDSTONE_RESOURCE_LIMITS"` and a message naming the problem. Defaults are never substituted. The Worker's `/health` does not check the limits, so test a repository route after changing them.

`inlineBlobMaxBytes` defaults to `256 KiB` (262,144). Values outside `4 KiB`–`1 MiB` are clamped to that range.

### Checking Tokens in the Worker

When tokens are required, the Worker verifies the bearer token before it opens a Durable Object, so unauthenticated requests cannot create repository databases. The Durable Object still checks the repository id and scope.

By default the Worker uses `BEDSTONE_TOKEN_HMAC_SECRET` and `BEDSTONE_TOKEN_ED25519_PUBLIC_KEY`. If your Durable Object calls `setTokenVerifierConfig()` with other keys, pass the same config to the Worker, or it refuses their tokens:

```ts
export default createBedstoneWorker({
  tokenVerifier: { ed25519PublicKey: "<base64url public key>" },
});
```

With `tokenVerifier: null` the Worker only checks that a token is present, and the Durable Object verifies it. Set `BEDSTONE_REQUIRE_TOKENS = "true"` in that case, because without token bindings the Worker cannot tell that tokens are required.

### Issuing a Capability Token

```ts
import { issueCapabilityTokenHs256 } from "@bedstone/cloudflare/tokens";

const tokenRes = await issueCapabilityTokenHs256(
  {
    bedstoneId: "bedstone:...",
    repoKey: "my-repo",
    scopes: ["read", "stage"],
    keyId: "gateway-1",
    ttlMs: 30_000,
  },
  env.BEDSTONE_TOKEN_HMAC_SECRET,
);
if (!tokenRes.ok) throw new Error(tokenRes.error.message);
const bearerToken = tokenRes.value;
```

### Binding Tokens to a Repository Key

A token always names a repository id (`bedstoneId`). Until a repository has an inception there is no id to compare with, so a `promote` token for repository A could submit A's inception under a different, unused key. The optional `repoKey` prevents that. It is the `:repoKey` in `/repos/:repoKey/*`, percent-decoded, which is also the name passed to `idFromName()`. A token whose `repoKey` names another repository is refused with `403 BindingMismatch`, by the Worker before it opens a Durable Object and by the Durable Object for direct RPC.

**If several tenants share a deployment, set `BEDSTONE_REQUIRE_REPO_KEY_BINDING = "true"`.** Tokens without a `repoKey` are then refused too. It is off by default so that existing tokens keep working. `createBedstoneWorker({ requireRepoKeyBinding: true })` does the same for HTTP requests through that Worker only.

`keyId` names the key that signed a token, not its holder. Many tokens can share one, and limits on forged or repeated submissions are counted per token.

## Package Entrypoints

| Entrypoint | Contents |
| --- | --- |
| `@bedstone/cloudflare` | `BedstoneDO`, `createBedstoneWorker`, capability token helpers, SQLite schema/projection helpers, blob & outbox utilities, and types. |
| `@bedstone/cloudflare/worker` | `BedstoneDO` and `createBedstoneWorker()` HTTP router (`/repos/:repoKey/*`, `/health`). |
| `@bedstone/cloudflare/tokens` | `issueCapabilityTokenHs256`, `issueCapabilityTokenEd25519`, `verifyCapabilityToken`, `extractBearerToken`, `requiredScopeForArtifactKind`. |

## Independent Verification

Exported bundles do not depend on this package or on TypeScript. [`reference/rust-verifier/`](https://github.com/IntentionalitySoftware/bedstone/tree/main/reference/rust-verifier) is a separate Rust implementation that shares no code with `@bedstone/core` and passes all 83 `conformance/v0.2/` vectors in CI.

## Links

- Documentation: [https://bedstone.dev](https://bedstone.dev)
- Repository: [IntentionalitySoftware/bedstone](https://github.com/IntentionalitySoftware/bedstone)
- License: MIT
