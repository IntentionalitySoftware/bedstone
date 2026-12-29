# Bedstone

Lightweight, open-source, Fossil-inspired **cryptographic artifact repository** for Cloudflare Durable Objects (SQLite) and R2.

> **Core invariant:** Validity lives in the signed artifact DAG, not the host. Any consumer or offline CLI can verify an entire repository from its signed `inception` artifact without trusting the hosting platform.

## Packages

| Package | Status | Description |
| --- | --- | --- |
| `@bedstone/core` | v0 ready | Zero-dependency TypeScript core: RFC 8785 JCS, standard WebCrypto (`SHA-256`, `Ed25519`, `ECDSA P-256` WebAuthn assertions), V0–V7 verification engine, pure reducer, deterministic tree diff, streaming NDJSON bundle codec, and `@bedstone/core/tools.json`. |
| `@bedstone/cloudflare` | Planned (Phase 2) | `BedstoneDO` (SQLite + FTS5 + R2 spillover), scoped capability tokens, outbox Claim-Check event emitter. |
| `@bedstone/cli` | Planned (Phase 2) | Offline-first Unix CLI with `--json` output for signing, inspecting, staging, promoting, exporting, and verifying bundles. |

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
