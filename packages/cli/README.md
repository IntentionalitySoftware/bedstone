# `@bedstone/cli`

The command line for [Bedstone](https://bedstone.dev) v0.3: signed, verifiable artifact repositories.

- **No dependencies** besides `@bedstone/core`. It runs on Node 24.7 or later and on Bun, with the WebCrypto that they ship.
- **Canonical JSON** from every command with `--json`, errors included. A store, a bundle, and a host that hold the same log print the same bytes. Only `explain` names where it read from, in `basis.source`.
- **Post-quantum keys by default.** `keygen` and `init` create ML-DSA-65 keys. Key files have mode `0600`, and no command sends or exports one. A command that would add a file with a private key to a repository refuses, unless you pass `--allow-private-keys`. You get a warning when others can read a key file.
- **Offline verification.** `bedstone verify` never uses the network.

Version 0.3 does not read or write repositories, bundles, or key files of v0.2.

## Install

```bash
npm install -g @bedstone/cli
```

## Quickstart

```bash
bedstone init
bedstone policy admit builder --roles stage --generate

echo '{"channel":"stable"}' > release.json
STAGE=$(bedstone stage --file release.json --key builder --summary "Add the release" --json | node -p "JSON.parse(require('fs').readFileSync(0, 'utf8')).digest")
bedstone explain "$STAGE"
bedstone promote "$STAGE" --key founder

bedstone export --out repo.ndjson
bedstone verify repo.ndjson
```

`init` creates the store in `.bedstone/` and the key `founder`, which signs when `--key` is missing.

## Commands

`bedstone --help` lists every command, and `bedstone <command> --help` shows its options.

| Command | Purpose |
| --- | --- |
| `keygen` | Create a key: `--type ml-dsa-65` (default), `ecdsa-p384`, `ecdsa-p256`, or `ed25519`. `--hybrid-with <classical type>` pairs ML-DSA-65 with a classical key. Prints guidance on how long standards accept the choice. |
| `init` | Create a repository, locally or with `--remote`. `--forked-from <repoId>/<digest>` names its origin. |
| `policy show\|admit\|remove\|gate\|set\|apply` | Read and change keys, roles, quorums, gates, ref modes, and other rules |
| `policy check-source` | Compare the policy with the one it names as its source |
| `delegate issue\|list\|revoke`, `revoke` | Give a key a bounded, expiring right to stage or record. Revoke keys and delegations. |
| `stage`, `commit` | Propose content for a ref, or put it there directly. Writes a delta when that is smaller (`--full-tree` and `--delta` force one form). `--entry` appends to a log ref. |
| `approve`, `reject`, `promote` | Decide on a stage and land it. `promote` cites the approvals that count unless `--approval` names them. |
| `integrate` | Merge stages onto the current head as one stage, with the built-in `disjointPaths` or a module named by `--with` |
| `record` | Append a signed record: `--topic`, `--payload`, `--schema`, `--series`, `--target`, `--external-target`, `--attach`, `--ephemeral` |
| `sign`, `submit` | Sign and append a draft that `--prepare <file>` wrote |
| `show`, `explain`, `timeline`, `files`, `stages`, `gates`, `refs`, `log`, `inspect` | Read artifacts, trees, and state |
| `diff`, `changes`, `blame`, `search` | Compare content, find who introduced it, and search it |
| `fingerprint` | Print the state fingerprint, now or `--at-seq <n>`. `--expect` fails on another one. |
| `export`, `sync`, `verify`, `checkpoint` | Write bundles (`--since-seq <n>` for a delta), keep a local copy of a host's log, verify, and read checkpoints |
| `health`, `resources`, `telemetry`, `repos`, `erase` | Ask about a host and manage it |

Some commands have a second name: `artifact` (`show`), `bundle` (`export`), `delegation` (`delegate`), `revocation` (`revoke`), and `policy-match` (`policy check-source`).

A digest can be shortened to a unique prefix of at least 4 characters. `ref:<name>` stands for the head of a ref.

### Signing with several keys, or with a passkey

Everyone who signs an artifact must be named before anyone signs it. Repeat `--key` for keys at hand. For the others, write a draft:

```bash
bedstone promote "$STAGE" --key founder --signer reviewer --prepare draft.json
bedstone sign draft.json --key reviewer --out reviewer.sig.json
bedstone submit draft.json --key founder --signature-file reviewer.sig.json
```

`sign` shows the digest, the repository, and the content of the draft before it signs. To sign only what you expect, pass `--expect-digest <digest>` or `--expected-id <repoId>`. The draft holds `webauthnChallenge`, the challenge for a passkey to sign.

### Hosts

`--remote <url>` takes the base URL of one repository and works with most commands. Put the access token in `BEDSTONE_TOKEN`.

```bash
export BEDSTONE_TOKEN=...
bedstone init --remote https://host.example/repos/demo
bedstone stage --file release.json --remote https://host.example/repos/demo
bedstone sync --remote https://host.example/repos/demo --dir ./copy
```

- Reads print the host's answer. With `--verify-remote` or `--expected-id <repoId>`, the CLI downloads the log, verifies it, and computes the answer itself.
- Before a write, the CLI verifies the log and checks the artifact against it. The private key stays on your machine.
- `sync` fetches only what follows the last position. The copy is read-only: write with `--remote`, then sync again.
- A host that stops answering is given up after 30 seconds without data (`--timeout-ms`). An answer may have 64 MiB, and a bundle 1 GiB (`--max-response-bytes`). Redirects are not followed, so pass the address of the host itself.
- `sync --full` repairs a damaged copy, and only from the repository that the copy held.
- The URL can have a path prefix and query parameters, such as `https://example.com/gateway/request?token=...`. The CLI sends the parameters with every request and hides their values in its errors. If an endpoint sets the same parameter, the endpoint's value is used. URLs often end up in shell history and server logs, so prefer `BEDSTONE_TOKEN` for secrets.

### Checkpoints

`verify` shows that every artifact in a bundle is valid. Only a checkpoint or a fingerprint you already trust shows that none is missing:

```bash
bedstone verify repo.ndjson --require-checkpoint --pin-file repo.pin.json
bedstone verify repo.ndjson --expect-fingerprint <fingerprint>
```

The pin file remembers the last checkpoint, so that an older or a different log is refused next time. When the policy defines checkpoints, `verify` fails on a bundle without one unless you pass `--allow-missing-checkpoint`.

## Programmatic use

```ts
import { runCli } from "@bedstone/cli";

const { exitCode, json } = await runCli(["verify", "repo.ndjson", "--json"]);
```

## Links

- Documentation: [bedstone.dev](https://bedstone.dev)
- Repository: [IntentionalitySoftware/bedstone](https://github.com/IntentionalitySoftware/bedstone)
- License: MIT
