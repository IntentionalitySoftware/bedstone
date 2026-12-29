# SeedSpec-in-Bedstone Scale & Workload Evaluation Harness

Deterministic, seeded multi-tier benchmark suite measuring real unpacked **SeedSpec Protocol 0.6** packages stored directly in **Bedstone** (`@bedstone/core`, `@bedstone/cloudflare` `BedstoneDO` in real `workerd`, and `@bedstone/cli` offline `bedstone verify --json` across Node 24 and Bun 1.4.4).

## Tiers

| Tier | Archetype | Files | Raw Size | Inline (`<= 64 KiB`) | R2 Spillover (`> 64 KiB`) | Bundled Packages |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **S** | Small Component SeedSpec | 17 | 63.4 KiB | 17 (63.4 KiB) | 0 (0 B) | 0 |
| **M** | Medium Module / Template SeedSpec | 165 | 2.12 MiB | 151 (460.9 KiB) | 14 (1.67 MiB) | 6 |
| **L** | Large App SeedSpec | 843 | 10.90 MiB | 791 (2.54 MiB) | 52 (8.36 MiB) | 22 (+ sub-packages) |
| **XL** | Big Multi-App Platform SeedSpec | 2,773 | 38.27 MiB | 2,635 (9.88 MiB) | 138 (28.39 MiB) | 60 (+ sub-packages) |

All packages follow SeedSpec Protocol 0.6 conventions grounded in `seedspec/seedspec` and `seedspec/reference-solutions` (`SPEC.md` with YAML frontmatter and `[success:<id>]` anchors, `seedspec.yaml`, sectioned YAML under `configuration/`, `prerequisites/`, `success/`, `tasks/`, `capabilities/`, custom `formats/*.schema.json`, typed `context-modules/*`, DTCG 2025.10 design tokens, and nested `bundled-packages/*`).

## Usage

Build the workspace packages first (`pnpm build`), then run:

```bash
# Run all 4 tiers (20 incremental version steps each) with human-readable output
pnpm eval:seedspec

# Machine-readable JSON output
pnpm eval:seedspec --json

# Run specific tiers, step count, seed, or write JSON output file
pnpm eval:seedspec --tiers s,m,l --steps 20 --seed 20261229 --out /tmp/seedspec-scale.json
```

## Workloads Measured Per Tier

1. **Initial Ingest & Commit:** WebAuthn ES256 `inception` + `policy`, concurrent content-addressed blob uploads (`PUT /blobs`) exercising SQLite inline vs. R2 spillover, initial `commit` manifest JCS size and submit latency, baseline DEFLATE-6 ZIP archive size.
2. **Incremental Multi-Agent Cycles (`N` version steps):** 1–3 file spec/policy/eval/R2 mutations, `diffTrees()`, ephemeral Ed25519 `stage()` + competing agent `stage()`, `ticket_delta` + `note`, WebAuthn ES256 `promote()`, competing `409 HeadMismatch`, periodic `gcStages()`, and exact cumulative 21-version DEFLATE-6 ZIP comparison.
3. **Search & Verification:** 5 FTS5 queries (targeted anchor, cross-package phrase, ticket, note, latest-step sentinel), full `verifyAndRebuild()`, `exportBundle()`, and offline `bedstone verify --json` in both Node 24 and Bun 1.4.4 with projection-digest parity verification.
4. **DO SQLite & R2 Breakdown:** Read-only inspection of the persisted `workerd` DO SQLite database via Node 24's built-in `node:sqlite` (`page_count * page_size`, freelist, WAL, `artifacts.raw_json`, `inline_blobs`, `stages.tree_json`, `search_fts` shadow tables, `policy_state`) plus R2 disk storage.
