# `@bedstone/cloudflare`

Cloudflare Durable Objects (SQLite + FTS5) and R2 adapter, scoped capability tokens, and transactional Claim-Check outbox emitter for Bedstone v0.

## Highlights

- **`BedstoneDO` (one SQLite Durable Object per repository):**
  - Authoritative tables: `artifacts` and `inline_blobs` (`<= 64 KiB`).
  - Rebuildable derived projections: `refs`, `files`, `stages`, `tickets`, `notes`, `alerts`, `approvals`, `policy_state`, and `search_fts` (SQLite FTS5).
  - Strict Async / Sync Transaction Seam: all R2 blob I/O, SHA-256 verification, capability token verification, and `@bedstone/core` V0–V6 WebCrypto checks complete before opening `ctx.storage.transactionSync(...)`.
  - R2 spillover at `blobs/<bedstone_id>/<sha256>` for blobs `> 64 KiB` with fail-closed `DigestMismatch` verification on fetch.
  - `verifyAndRebuild()` verifies the entire authoritative artifact log and blobs asynchronously via `@bedstone/core`, reports any derived-table divergence, and atomically rebuilds all derived tables and FTS5 inside a single `transactionSync`.
  - Alarm-driven `gcStages()` deletes only unpromoted expired/rejected/superseded `stage` artifacts and unreferenced staged blobs (inline + R2), preserving promoted stages permanently.
  - `exportBundle()` produces a deterministic NDJSON bundle verifiable completely offline.
- **Scoped Capability Tokens (`@bedstone/cloudflare/tokens`):**
  - Short-lived `hs256` and `ed25519` bearer tokens with no 60-second TTL floor.
  - Strictly scoped to `{ bedstoneId, scopes: ("read" | "stage" | "append" | "promote")[], keyId, expiresAt }`.
  - Enforced on every DO entrypoint in addition to `@bedstone/core` manifest cryptography.
- **Pluggable Claim-Check Outbox:**
  - Atomic `event_outbox` rows drained idempotently via Cloudflare Queue binding (`BEDSTONE_EVENTS`) or a pluggable host callback (`Zero CF_API_TOKEN`).
