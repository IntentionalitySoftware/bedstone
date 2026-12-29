# Cloudflare-Artifacts-Replacement Workload Eval Suite

Empirical workload evaluation harness comparing `BedstoneDO` (Cloudflare Durable Object SQLite + FTS5 + R2 + `@bedstone/core` cryptographic DAG) against real-world agent storage patterns from Cloudflare Artifacts, Archil / ArtifactFS, Upstream, and `zzmq.dev`.

## Workloads

- **Workload A — Parallel Agent Swarm Contention (10, 25, 50 concurrent clients):** Mixed reads (`getFile`), FTS5 `search`, blob uploads, competing `stage()` proposals, and `ticket_delta` / `note` appends against a ~165-file SeedSpec repo in one `BedstoneDO`, followed by an N-way concurrent `promote()` race, `gcStages()` cleanup, and `verifyAndRebuild()` zero-drift verification.
- **Workload B — Selective / Partial Hydration (Tier L ~843 files / ~11 MiB & Tier XL ~2,773 files / ~38 MiB):** Genuine cold-DO and warm-DO latency + byte-transfer measurements for root metadata/entrypoints, a nested ~14-file child SeedSpec package, an R2-containing child package, and FTS5-driven top-5 sparse hydration, directly compared against full `GET /bundle` downloads and full DEFLATE-6 `.zip` archives + real `inflateRawSync` unpacking.
- **Workload C — Unified Governance, Time-Travel, Rollback & Portable Handoff Bundle:** 10 promoted versions + 5-delta Fossil review ticket thread + tech notes + raised & resolved security alert + standalone WebAuthn HITL release approval inside one `BedstoneDO`; point-in-time `v2` inspection & `diffTrees(v2, v10)`; cryptographic `v6 -> v11` rollback; streaming `GET /bundle` export; and offline `bedstone verify <bundle> --json` parity across Node 24 and Bun 1.4.4.
- **Workload D — Agent Tool-Catalog & Adversarial Containment Eval:** Validates every manifest generated across Workloads A–C against `@bedstone/core/tools.json` schemas and executes 10 distinct HTTP escalation attacks from an untrusted agent armed with a real `stage`-scoped Ed25519 key + `stage`/`append` capability token (plus defense-in-depth leaked-token checks), asserting 0/10 bypasses.

## Usage

```bash
corepack pnpm eval:workloads
corepack pnpm eval:workloads --json
node --no-warnings=ExperimentalWarning evals/artifacts-workloads/src/runner.ts --workloads a,d --json
```
