# Bedstone

Lightweight, open-source, Fossil-inspired **cryptographic artifact repository** for Cloudflare Durable Objects (SQLite) and R2.

> **Core invariant:** Validity lives in the signed artifact DAG, not the host. Any consumer or offline CLI can verify an entire repository from its signed `inception` artifact without trusting the hosting platform.

## Packages

| Package | Status | Description |
| --- | --- | --- |
| `@bedstone/core` | Implemented | Zero-dependency TypeScript core: RFC 8785 JCS, standard WebCrypto (`SHA-256`, `Ed25519`, `ECDSA P-256` WebAuthn assertions), V0–V7 verification engine, pure reducer, deterministic tree diff, streaming NDJSON bundle codec, and `@bedstone/core/tools.json`. |
| `@bedstone/cloudflare` | Implemented | `BedstoneDO` (SQLite + FTS5 + R2 spillover), partial-hydration HTTP endpoints with ETag/304, scoped capability tokens, and transactional Claim-Check outbox event emitter. |
| `@bedstone/cli` | Implemented | Offline-first Unix CLI with `--json` output for signing, inspecting, staging, promoting, policy management, exporting, and zero-network bundle verification. |

## Policy Separation

Bedstone enforces a strict separation between two kinds of policy:

- **Bedstone policy (repository authority, outside the file tree):** Signed `inception` and `policy` artifacts live outside the repository file tree (defaulting to `--ref policy` in the CLI so authority updates never clobber `main` or invalidate open stages). They govern per-repository signer membership, roles, revocation, protected refs, and quorum requirements. A `stage` artifact can never modify repository authority.
- **Application / domain policy (versioned content, inside the file tree):** Application or domain policy documents live inside the file tree as normal versioned files. They are proposed via `stage` and promoted onto committed refs via `promote` under the repository's Bedstone policy.

## Design Guarantees

- **Zero external runtime dependencies in `@bedstone/core`** — pure strict TypeScript + standard `crypto.subtle`; runs identically on Node 24+, Bun, Cloudflare Workers, and browsers.
- **No Effect** — explicit discriminated `Result<T, BedstoneError>` return values and plain-object ports (`{ clock, blobs, crypto, events }`).
- **Parent-policy verification (V0–V7)** — every committed artifact and policy update is verified against the policy active at its first parent, preventing self-authorization.
- **First-class staging vs. promotion** — ephemeral `stage` keys cannot advance committed refs; promotion requires an authorized promoter quorum (including WebAuthn `UV=1` and optional `deviceBoundOnly` `BE=0`).

## Development

```bash
pnpm install
pnpm typecheck
pnpm build
pnpm test
pnpm test:bun
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, explicit trust boundaries, and vulnerability reporting instructions.

## License

[MIT](LICENSE)
