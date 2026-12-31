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
  - Alarm-driven, indexed O(1) `stages(status, protected_count, expires_at)` and `SQLITE_FULL`-safe `gcStages()` removes only unpromoted expired/rejected/superseded `stage` artifacts (freeing heavy rows before recording replay-blocking tombstones), unreferenced blobs, and expired delivered outbox rows while preserving promoted stages permanently.
  - Configurable host resource management & admission control (`BedstoneResourceLimits`, 4-band hysteresis storage protection with `recoveryReserveBytes`, per-repo/signer/issuer rate & open-stage fairness quotas, streaming ingress body bounds, R2 upload/orphan budgets, outbox retention bounds, and optional Worker `BEDSTONE_RATE_LIMITER`) returning typed `PayloadTooLarge` (413), `RateLimited` (429), and `CapacityExceeded` (507) errors strictly distinct from protocol verification failures.
  - Bounded, separately authorized observer telemetry (`GET /telemetry/proposal-activity`, `getProposalActivity()`, `purgeTelemetry()`, and optional deduplicated `onTelemetryThreshold` hook): expiring time buckets (`telemetryWindowSeconds`, `maxTelemetryWindows`), capped per-window cardinality setting `partial: true`, grouping by `(targetRef, baseCommit, policyDigest, treeDigest)`, strict separation of `preAuthRefusals` from verified activity, and zero sensitive content—strictly outside signed history, bundles, checkpoints, projections, and portable `explain`.
  - `exportBundle()` produces a deterministic NDJSON bundle verifiable completely offline.
- **Scoped Capability Tokens (`@bedstone/cloudflare/tokens`):**
  - Short-lived `hs256` and `ed25519` bearer tokens with no 60-second TTL floor.
  - Strictly scoped to `{ bedstoneId, scopes: ("read" | "stage" | "append" | "promote" | "telemetry")[], keyId, expiresAt }`.
  - `telemetry` is strictly isolated: `read`/`stage`/`append`/`promote` tokens cannot read or purge telemetry (`403 InsufficientRole`), and `telemetry`-only tokens cannot access repository files, bundles, blobs, or writes (`403 InsufficientRole`).
  - Enforced on every DO entrypoint in addition to `@bedstone/core` manifest cryptography.
- **Transactional Claim-Check Outbox:**
  - Atomic `event_outbox` rows drained idempotently via Cloudflare Queue binding (`BEDSTONE_EVENTS`) or a pluggable host callback.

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

### Issuing a Capability Token

```ts
import { issueCapabilityTokenHs256 } from "@bedstone/cloudflare/tokens";

const tokenRes = await issueCapabilityTokenHs256(
  {
    bedstoneId: "bedstone:...",
    scopes: ["read", "stage"],
    keyId: "gateway-1",
    ttlMs: 30_000,
  },
  env.BEDSTONE_TOKEN_HMAC_SECRET,
);
if (!tokenRes.ok) throw new Error(tokenRes.error.message);
const bearerToken = tokenRes.value;
```

## Package Entrypoints

| Entrypoint | Contents |
| --- | --- |
| `@bedstone/cloudflare` | `BedstoneDO`, `createBedstoneWorker`, capability token helpers, SQLite schema/projection helpers, blob & outbox utilities, and types. |
| `@bedstone/cloudflare/worker` | `BedstoneDO` and `createBedstoneWorker()` HTTP router (`/repos/:repoKey/*`, `/health`). |
| `@bedstone/cloudflare/tokens` | `issueCapabilityTokenHs256`, `issueCapabilityTokenEd25519`, `verifyCapabilityToken`, `extractBearerToken`, `requiredScopeForArtifactKind`. |

## Links

- Documentation: [https://bedstone.dev](https://bedstone.dev)
- Repository: [IntentionalitySoftware/bedstone](https://github.com/IntentionalitySoftware/bedstone)
- License: MIT
