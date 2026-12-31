# `@bedstone/cli`

Offline-first Unix CLI for [Bedstone](https://bedstone.dev) cryptographic artifact repositories.

## Guarantees

- **Zero third-party runtime dependencies** — depends only on `@bedstone/core` (uses Node 24+ / Bun built-ins and standard WebCrypto `crypto.subtle`).
- **Machine-readable `--json` output** on every command (including structured `BedstoneError` JSON and non-zero exit codes on failure).
- **Local Ed25519 key storage** under `.bedstone/keys/` (mode `0600`, never exported into bundles).
- **Strictly offline verification** — `bedstone verify` never opens network connections and supports TUF-style checkpoint pin files (`--pin-file`, `--require-checkpoint`).

## Install

```bash
npm install -g @bedstone/cli
# or as a local dev dependency
pnpm add -D @bedstone/cli
```

## Quickstart

```bash
# 1. Initialize a repository with a founding Ed25519 key and inception artifact
bedstone init --rp-id example.com --key-id founder --json

# 2. Generate a staging key and admit it to repository policy
bedstone keygen --key-id agent-1 --json
bedstone policy admit --key-id agent-1 --roles stage --key founder --json

# 3. Stage a file change and promote it to main
echo "# Hello Bedstone" > README.md
STAGE=$(bedstone stage --file README.md --key agent-1 --json | node -e "const d = JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.stageDigest)")
bedstone promote "$STAGE" --ref main --key founder --json

# 4. Export a deterministic NDJSON bundle and verify it completely offline
bedstone export --out repo.ndjson --json
bedstone verify repo.ndjson --json
```

## Commands

| Command | Description |
| --- | --- |
| `bedstone init` | Initialize a local repository with founding Ed25519 key and signed `inception` artifact. |
| `bedstone verify` | Zero-network cryptographic verification of a bundle file, `-` stdin, or local repo (`--expected-id`, `--pin-file`, `--require-checkpoint`, `--allow-missing-checkpoint`). |
| `bedstone inspect` | Inspect repository identity, refs/heads, active policy, and projection counts. |
| `bedstone log` | List verified artifact DAG entries (`--kind`, `--ref`, `--limit`, `--reverse`). |
| `bedstone diff` | Deterministic tree diff between refs, commits, stage digests, or working directory. |
| `bedstone files` | List prefix-filtered files on a ref (with optional `--inline` batch hydration). |
| `bedstone tickets` | List/show tickets and append signed `ticket_delta` artifacts (`list\|show\|add\|update`). |
| `bedstone notes` | List/show notes and append signed `note` artifacts (`list\|show\|add`). |
| `bedstone alerts` | List/show alerts and append signed `alert` artifacts (`list\|show\|add --resolves`). |
| `bedstone stage` | Stage proposed file tree changes (`--from`, `--file`, `--remove`, delegated certs) or check gate readiness (`stage status <digest>`). |
| `bedstone approve` | Record a signed scoped or unscoped approval/rejection for a `stage_digest`. |
| `bedstone promote` | Promote a verified `stage_digest` onto a target ref with CAS, approval gates, and promoter quorum. |
| `bedstone export` | Export a deterministic canonical NDJSON + blob bundle (never exports private keys). |
| `bedstone keygen` | Generate a local Ed25519 signing keypair (mode `0600`). |
| `bedstone policy` | Inspect or update repository signer policy (`show\|admit\|revoke\|quorum\|gates\|checkpoint`). |
| `bedstone delegate` | Issue 1-hop attenuated Ed25519 delegation certificates (`issue`). |

### Optional Remote Mode

Pass `--remote <url> --token <bearer>` (or set `BEDSTONE_TOKEN`) on read, export, stage, approve, promote, policy, and append commands to interact with a `BedstoneDO` HTTP endpoint while still verifying fetched state locally via `@bedstone/core`. `bedstone verify` is always strictly offline.

The remote URL can have a path prefix and query parameters, such as `--remote "https://example.com/gateway/request?token=..."`. The CLI sends those parameters with every request and removes their values from its error messages. If an endpoint sets the same parameter, the endpoint's value is used. Prefer `BEDSTONE_TOKEN` for secrets, because URLs often end up in shell history and server logs.

### Programmatic API

```ts
import { runCli } from "@bedstone/cli";

const result = await runCli(["--help"]);
console.log(result.exitCode);
```

## Links

- Documentation: [https://bedstone.dev](https://bedstone.dev)
- Repository: [IntentionalitySoftware/bedstone](https://github.com/IntentionalitySoftware/bedstone)
- License: MIT
