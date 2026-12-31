# Bedstone

Lightweight, open-source, Fossil-inspired **cryptographic artifact repository** for Cloudflare Durable Objects (SQLite + R2) and Rivet Actors.

> **Core invariant:** Validity lives in the signed artifact DAG, not the host. Any consumer or offline CLI can verify an entire repository from its signed `inception` artifact without trusting the hosting platform.

## Packages

| Package | Status | Description |
| --- | --- | --- |
| `@bedstone/core` | Implemented | Zero-dependency TypeScript core: RFC 8785 JCS, standard WebCrypto (`SHA-256`, `Ed25519`, `ECDSA P-256` WebAuthn assertions), V0–V7 verification engine, pure `explainArtifact`, 1-hop delegated issuers, scoped approval gates, GC-safe TUF-style checkpoints, pure reducer, deterministic tree diff, streaming NDJSON bundle codec, and `@bedstone/core/tools.json` (17 tools, 72 `$defs`). |
| `@bedstone/cloudflare` | Implemented | `BedstoneDO` (SQLite + FTS5 + R2 spillover), configurable `BedstoneResourceLimits` with 4-band hysteresis and typed `413`/`429`/`507` capacity refusals, separately authorized `GET /telemetry/proposal-activity` (`telemetry` scope), partial-hydration HTTP endpoints with ETag/304, atomic checkpoint signing (`GET /checkpoint`), stage gate status (`GET /stages/:digest/gates`), scoped `bst1` capability tokens, and transactional Claim-Check outbox emitter. |
| [`@bedstone/rivet`](packages/rivet/README.md) | Implemented | `createBedstoneActor()` for Rivet Actors (`rivetkit`): the same HTTP API, capability tokens, approval gates, checkpoints, resource limits, and telemetry on per-actor SQLite + FTS5, plus typed actions, a pluggable `BedstoneBlobStore`, and optional realtime `bedstone:event` broadcasts. |
| `@bedstone/cli` | Implemented | Offline-first Unix CLI with `--json` output for signing, inspecting, single-call `bedstone explain <digest-or-ref> --json`, delegated certificates, scoped approvals, bounded remote staging (`PUT /blobs`), promoting, policy management, exporting, and zero-network bundle + checkpoint pin verification. |

## Policy Separation

Bedstone enforces a strict separation between two kinds of policy:

- **Bedstone policy (repository authority, outside the file tree):** Signed `inception` and `policy` artifacts live outside the repository file tree (defaulting to `--ref policy` in the CLI so authority updates never clobber `main` or invalidate open stages). They govern per-repository signer membership, roles, 1-hop delegation authority, emergency revocation, scoped approval gates, checkpoint signers, protected refs, and quorum requirements. A `stage` artifact can never modify repository authority.
- **Application / domain policy (versioned content, inside the file tree):** Application or domain policy documents live inside the file tree as normal versioned files. They are proposed via `stage` and promoted onto committed refs via `promote` under the repository's Bedstone policy.

## Design Guarantees

- **Zero external runtime dependencies in `@bedstone/core`** — pure strict TypeScript + standard `crypto.subtle`; runs identically on Node 24+, Bun, Cloudflare Workers, and browsers.
- **No Effect** — explicit discriminated `Result<T, BedstoneError>` return values and plain-object ports (`{ clock, blobs, crypto, events }`).
- **Parent-policy verification (V0–V7)** — every committed artifact and policy update is verified against the active policy lineage, preventing self-authorization.
- **First-class staging vs. promotion** — ephemeral or delegated keys cannot advance committed refs; promotion requires an authorized promoter quorum (including WebAuthn `UV=1` and optional `deviceBoundOnly` `BE=0`).
- **1-hop delegated issuers & monotonic emergency revocation** — designated issuers can mint attenuated, time-bounded Ed25519 delegation certificates (`delegated-ed25519`) for `stage`, `ticket_delta`, `note`, and `alert` without mutating repository policy; `emergencyRevocation` allows low-ceremony strictly monotonic revocation with anti-lockout guards.
- **Per-repo scoped approval gates** — `policy.approvalGates` enforce per-scope, per-ref cryptographic approval quorums (with latest-decision-wins rejection semantics, optional WebAuthn `UV=1` / `BE=0`, and `distinctFromAuthor`) before fast-forward approval-backed promotion.
- **GC-safe TUF-style checkpoints & optional per-ticket chaining** — `policy.checkpointPolicy` authorizes monotonic signed checkpoints over committed `refs` and permanent non-branch artifacts (`ticket_delta`, `note`, `alert`, `approval`), deliberately excluding GC-able unpromoted stages so `gcStages()` never breaks offline checkpoint verification. Consumers pin checkpoints locally (`bedstone verify --pin-file <path> --require-checkpoint`) to detect rollback, equivocation, and omission, and `ticket_delta` artifacts optionally chain via `prev_ticket_delta`.
- **Deterministic `explain` & language-agnostic conformance suite (`conformance/v0.2/`)** — `bedstone explain <digest-or-ref> --json` (backed by pure `explainArtifact`) explains open stages, historical promotions/commits, and signed decisions (including GC'd targets) in one deterministic call. `conformance/v0.2/` ships 83 normative vectors across 53 fixtures so independent TypeScript, Rust, or Go implementations reach identical protocol conclusions.
- **Host resource budgets & separately authorized observer telemetry (`@bedstone/cloudflare`)** — Configurable `BedstoneResourceLimits` protect busy Durable Objects with 4-band storage utilization hysteresis (`normal` / `elevated` / `constrained` / `critical` + `recoveryReserveBytes`), typed `413 PayloadTooLarge` / `429 RateLimited` / `507 CapacityExceeded` refusals distinct from protocol errors, indexed O(1) expiry alarms, and `SQLITE_FULL`-safe GC preserving replay tombstones. `GET /telemetry/proposal-activity` exposes bounded expiring time-bucket aggregates under a dedicated `telemetry` capability scope strictly outside signed history, bundles, checkpoints, and portable `explain`.

## Quickstart (Offline)

```bash
# 1. Initialize a signed repository with a local Ed25519 founding key
bedstone init --rp-id bedstone.dev --allowed-origin https://bedstone.dev

# 2. Admit a staging key (authority updates default to --ref policy)
bedstone policy admit --key-id builder --roles stage --generate

# 3. Stage file changes without advancing main, then promote onto main
bedstone stage --from ./workspace --key builder --summary "Add release config"
bedstone promote <stage_digest> --ref main --key founder

# 4. Export a deterministic NDJSON bundle and verify it completely offline
bedstone export --out repo.ndjson
bedstone verify repo.ndjson
```

To bootstrap a remote `BedstoneDO` Worker, run `bedstone init` locally (it intentionally rejects `--remote`), submit the signed inception artifact to `POST /inception`, and pass `--remote <url>` on subsequent commands. Add `--require-checkpoint --pin-file <path>` on `bedstone verify` once `policy.checkpointPolicy` and a checkpoint signer are configured (see [bedstone.dev/deploy](https://bedstone.dev/deploy/)).

## Write Complexity & Checkpoint Scaling

Measured on a fixed 10-file tree in Cloudflare `workerd` across **0**, **1,000**, and **10,000** prior permanent non-branch artifacts (`note`, `approval`, `alert`, `ticket_delta`):

- **O(1) incremental verification, `stage`, & non-checkpointed `promote` writes:** `verifyArtifactIncremental()` and `stage` writes stay O(1) in history length (**2–3 ms** `workerd` p50 across 0–10,000 prior permanent non-branch artifacts, checkpoint signing OFF or ON). Non-checkpointed `promote` uses O(1) `search_fts_keys` rowid cleanup (**63 SQLite rows read**, **3.0 ms** `workerd` p50 across 0–10,000 prior artifacts).
- **O(N) permanent writes when host checkpoint signing is active:** When 1-of-1 host checkpoint signing is enabled, permanent writes (`promote`, `policy`, `commit`, `note`, `approval`, `alert`, `ticket_delta`) recompute `permanent_non_branch_digest` over the ordered permanent log (**4.0 ms** @ 0, **6.0 ms** @ 1k, **33.0 ms** @ 10k `workerd` p50). Run `pnpm bench:checkpoints` to reproduce.

## Development

```bash
pnpm install
pnpm typecheck
pnpm build

# Test & cross-runtime parity suites
pnpm test              # Node 24 Vitest (core + CLI)
pnpm test:conformance  # 83 language-agnostic protocol conformance vectors (conformance/v0.2/)
pnpm test:cli          # CLI tests only
pnpm test:cloudflare   # Cloudflare Workers (workerd) Durable Object suite
pnpm test:rivet        # Rivet Actors host against the real rivetkit engine
pnpm test:bun          # Bun runtime tests + Node/Bun core & CLI byte-parity checks

# Fuzzing, evaluations & benchmarks
pnpm evals:typecheck   # Typecheck all fuzzers, benchmarks, and workload evals
pnpm fuzz:smoke        # Quick smoke run across stateful, v0.2, mutation & 3-runtime differential fuzzers
pnpm fuzz              # Full fuzzing suite (fuzz:stateful, fuzz:v02, fuzz:mutation, fuzz:diff)
pnpm eval:workloads    # End-to-end Workloads A-D (catalog validation + 11-attack HTTP containment)
pnpm bench:all         # Core + Workers microbenchmarks (bench, bench:workers)
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, explicit trust boundaries, and vulnerability reporting instructions.

## Continuous Integration

CI workflows run on [Blacksmith](https://www.blacksmith.sh/).

<a href="https://www.blacksmith.sh/">
  <img src=".github/assets/blacksmith-ci.png" alt="CI powered by Blacksmith" width="210" />
</a>

## Intentionality Software

<a href="https://intentionality.software">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/intentionality-software-dark.png" />
    <img src=".github/assets/intentionality-software-light.png" alt="Intentionality Software" width="200" />
  </picture>
</a>

*Thoughtful tools for meaningful work.*

- **[CanvasView](https://canvasview.dev)** — Shared canvases for teams and agents.
- **[SeedSpec](https://seedspec.dev)** — Portable spec protocol for AI agents.
- **[mayotray](https://mayotray.dev)** — Headless engines for apps and agents.
- **[Bedstone](https://bedstone.dev)** — Self-hosted cryptographic artifact repositories.

## License

[MIT](LICENSE)
