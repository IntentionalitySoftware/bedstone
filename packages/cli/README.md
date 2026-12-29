# `@bedstone/cli`

Offline-first Unix CLI for [Bedstone](https://bedstone.dev) cryptographic artifact repositories.

- Zero external runtime dependencies beyond `@bedstone/core` (uses Node 24+ / Bun built-ins and standard WebCrypto `crypto.subtle`).
- Machine-readable `--json` output on every command (including structured `BedstoneError` JSON + non-zero exit code on failure).
- Local Ed25519 key generation and signing stored under `.bedstone/keys/` (mode `0600`, never exported into bundles).
- Strictly offline, zero-network `bedstone verify <bundle>` supporting bundle files, `-` stdin pipes, and local repositories.

## Commands

- `bedstone init [--rp-id <id>] [--allowed-origin <origin>] [--key-id <id>] [--jwk] [--signed-at <ms>] [--dir <path>] [--initial-dir <dir>] [--json]`
- `bedstone verify [bundle|-|dir] [--expected-id <bedstone:...>] [--json]`
- `bedstone inspect [target] [--ref <ref>] [--json]`
- `bedstone log [--kind <k,...>] [--ref <ref>] [--limit <n>] [--reverse] [--json]`
- `bedstone diff [from] [to] [--stage <digest>] [--workdir <dir>] [--json]`
- `bedstone tickets [list|show <id>|add|update] [--json]`
- `bedstone notes [list|show <digest>|add] [--json]`
- `bedstone alerts [list|show <digest>|add --resolves <digest>] [--json]`
- `bedstone stage [--from <dir>|--file <path>|--remove <path>] [--base <ref|digest>] [--policy-ref <digest>] [--stage-id <id>] [--ttl-ms <ms>] [--signed-at <ms>] [--key <key>] [--json]`
- `bedstone promote <stage_digest> [--ref <ref>] [--key <key> ...] [--signature-file <path> ...] [--prepare-unsigned] [--json]`
- `bedstone export [--out <path>|-] [--json]`
- `bedstone keygen --key-id <id> [--out <path>] [--json]`
- `bedstone policy [show|admit|revoke|quorum] [--json]`

Optional remote mode: pass `--remote <url> --token <bearer>` (or `BEDSTONE_TOKEN`) on read/export/stage/promote/append commands to talk to a `BedstoneDO` HTTP endpoint while still verifying fetched bundles locally via `@bedstone/core`. `bedstone verify` is always strictly offline.
