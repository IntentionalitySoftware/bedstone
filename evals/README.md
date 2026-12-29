# Bedstone Eval Suite — Fuzzing & Performance Benchmarks

Property-based / differential fuzzing and cross-runtime performance benchmarking for `@bedstone/core` and `@bedstone/cloudflare` across **Node 24**, **Bun 1.4.4**, and **Cloudflare Workers (`workerd`)**.

## Quick Commands

Build workspace packages first (`pnpm build`), then run:

| Script | Description | Key Flags |
| :--- | :--- | :--- |
| `pnpm fuzz` | Run all 3 fuzzing suites (stateful DO, mutation, cross-runtime differential) | `--seed=<N>`, `--runs=<N>`, `--steps=<N>`, `--mutations=<N>`, `--cases=<N>`, `--json` |
| `pnpm fuzz:smoke` | Fast bounded CI smoke run (< 2 s) | `--seed=<N>`, `--json` |
| `pnpm fuzz:stateful` | Seeded Stateful DAG + Reducer + `BedstoneDO` SQLite/FTS5/R2 + Node/Bun offline verifier | `--seed=<N>`, `--runs=<N>`, `--steps=<N>`, `--json` |
| `pnpm fuzz:mutation` | Fail-closed mutation fuzzer across manifests, JCS, DER, WebAuthn, bundles, and blobs | `--seed=<N>`, `--mutations=<N>`, `--json` |
| `pnpm fuzz:diff` | Cross-runtime differential fuzzer (Node 24 vs. Bun 1.4.4 vs. `workerd`) | `--seed=<N>`, `--cases=<N>`, `--json` |
| `pnpm bench` | Core microbenchmarks across Node 24, Bun 1.4.4, and `workerd` | `--batch-ms=<N>`, `--json` |
| `pnpm bench:workers` | Cloudflare `BedstoneDO` SQLite + FTS5 + R2 scale, spillover, GC & CAS benchmarks | `--samples=<N>`, `--quick`, `--json` |
| `pnpm bench:all` | Run both `bench` and `bench:workers` | — |

## Layout

```text
evals/
  shared/      # Deterministic PRNG, percentile stats, Markdown tables, crypto fixtures, wrangler host
  workers/     # workerd eval Worker wrapping BedstoneDO + /eval/diff + /eval/bench-core + /eval/do-rpc
  fuzz/        # Stateful DAG+DO fuzzer, fail-closed mutation fuzzer, 3-runtime differential fuzzer
  bench/       # Core 3-runtime microbenchmarks & BedstoneDO SQLite/R2 scale benchmarks
```
