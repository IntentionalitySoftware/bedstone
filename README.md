# Bedstone

Lightweight, open-source, Fossil-inspired **cryptographic artifact repository** for Cloudflare Durable Objects (SQLite) and R2.

> **Core invariant:** Validity lives in the signed artifact DAG, not the host. Any consumer or offline CLI can verify an entire repository from its signed `inception` artifact without trusting the hosting platform.

## Packages

| Package | Status | Description |
| --- | --- | --- |
| `@bedstone/core` | Implemented | Zero-dependency TypeScript core: RFC 8785 JCS, standard WebCrypto (`SHA-256`, `Ed25519`, `ECDSA P-256` WebAuthn assertions), V0–V7 verification engine, 1-hop delegated issuers, scoped approval gates, GC-safe TUF-style checkpoints, pure reducer, deterministic tree diff, streaming NDJSON bundle codec, and `@bedstone/core/tools.json`. |
| `@bedstone/cloudflare` | Implemented | `BedstoneDO` (SQLite + FTS5 + R2 spillover), partial-hydration HTTP endpoints with ETag/304, atomic checkpoint signing (`GET /checkpoint`), stage gate status (`GET /stages/:digest/gates`), scoped capability tokens, and transactional Claim-Check outbox event emitter. |
| `@bedstone/cli` | Implemented | Offline-first Unix CLI with `--json` output for signing, inspecting, delegated certificates, scoped approvals, staging, promoting, policy management, exporting, and zero-network bundle + checkpoint pin verification. |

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

## Development

```bash
pnpm install
pnpm typecheck
pnpm build

# Test & cross-runtime parity suites
pnpm test              # Node 24 Vitest (core + CLI)
pnpm test:cli          # CLI tests only
pnpm test:cloudflare   # Cloudflare Workers (workerd) Durable Object suite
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

## License

[MIT](LICENSE)
