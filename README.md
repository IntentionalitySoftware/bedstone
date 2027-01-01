# Bedstone

Signed, verifiable artifact repositories. Bedstone keeps files, decisions, and records in one append-only log of signed artifacts. It hosts a repository on Cloudflare Durable Objects or on Rivet Actors, and anyone can verify it offline.

> **Core invariant:** validity lives in the signed log, not in the host. Whoever holds the log and the repository ID can verify all of it without trusting the server it came from.

This is version 0.3. It does not read v0.2 repositories, bundles, or tokens.

## Packages

| Package | What it is |
| --- | --- |
| [`@bedstone/core`](packages/core/README.md) | The protocol in TypeScript, without runtime dependencies: verify, explain, sync, and sign. Includes JSON Schemas for tools in `@bedstone/core/tools.json`. |
| [`@bedstone/cloudflare`](packages/cloudflare/README.md) | A host for Cloudflare Workers: one SQLite Durable Object for each repository, with large blobs in R2 |
| [`@bedstone/rivet`](packages/rivet/README.md) | The same host for Rivet Actors: the HTTP API, an action for each route, and realtime events |
| [`@bedstone/cli`](packages/cli/README.md) | The `bedstone` command: local repositories, both hosts, and offline verification |
| [`reference/rust-verifier/`](reference/rust-verifier/README.md) | An independent verifier in Rust, written from the specification alone |

[`specs/v0.3.md`](specs/v0.3.md) defines the protocol, and [`conformance/v0.3/`](conformance/v0.3/README.md) holds 1,075 test vectors for it. The TypeScript and Rust implementations share no code and pass every vector.

## Quickstart

The packages are not on npm yet, so build them from this repository. You need Node.js 24.7 or later and pnpm.

```bash
pnpm install && pnpm build
alias bedstone="node --no-warnings $PWD/packages/cli/dist/bin.js"
```

Then create a repository, propose a change with one key, and land it with another:

```bash
mkdir demo && cd demo
bedstone init
bedstone policy admit builder --roles stage --generate

echo '{"channel":"stable"}' > release.json
STAGE=$(bedstone stage --file release.json --key builder --summary "Add the release" --json | node -p "JSON.parse(require('fs').readFileSync(0, 'utf8')).digest")
bedstone promote "$STAGE" --key founder

bedstone export --out repo.ndjson
bedstone verify repo.ndjson
```

`init` creates the key `founder`. Both keys are ML-DSA-65, the default. To work against a host instead, add `--remote <url>` and set `BEDSTONE_TOKEN`.

## How it works

Nine kinds of signed artifact make up a repository:

| Kind | Purpose |
| --- | --- |
| `inception` | Creates the repository. Its digest is the repository ID. |
| `policy` | Replaces the rules: keys, roles, quorums, approval gates, and ref modes |
| `commit` | Puts content on a ref directly, where the policy allows it |
| `stage` | Proposes content for a ref without changing it |
| `approval` | Approves or rejects a stage |
| `promote` | Lands a stage on its ref |
| `delegation` | Lets another key sign stages or records, within bounds and for a limited time |
| `revocation` | Revokes keys and delegations, permanently |
| `record` | Adds a signed statement about artifacts or anything else: a note, a tag, an alert, a receipt |

- **Proposing and landing are separate.** A key that may only stage can never move a ref. Approval gates can require several approvers, a passkey, or someone other than the author.
- **Authority lives outside the files.** A stage cannot change who may sign. Only a `policy` artifact can, under the quorum of the policy it replaces.
- **History is permanent.** A correction is a new `record` that points at the old artifact. A host may discard only expired stages that nothing durable refers to, together with the approvals and ephemeral records on them.
- **Large trees stay cheap to change.** A commit or stage can carry a `treeDelta` of the changed paths. Its `treeDigest` still covers the whole tree.
- **One fingerprint for the state.** Two copies with the same `stateFingerprint` hold the same durable history in the same order. Collecting old stages does not change it.
- **Delta sync.** A replica asks for what follows its last position and verifies what it adds.
- **Expected failures are values.** Functions return `Result<T, BedstoneError>`. An invalid artifact, missing evidence, an algorithm the runtime lacks, and a host that refuses are four different outcomes.

## Keys

| Type | Use |
| --- | --- |
| `ml-dsa-65` | The default: post-quantum signatures (FIPS 204) |
| `ecdsa-p384` | Classical keys that remain acceptable on their own for now |
| `ecdsa-p256`, `ed25519` | Existing hardware and interoperability |
| `webauthn-es256` | Passkeys |

Each classical type can be paired with an ML-DSA-65 key as one hybrid key. `bedstone keygen` prints how long each choice stays acceptable under the NIST transition schedule as revised on December 30, 2026. That schedule is guidance. What a repository accepts is decided by its policy, with `allowedKeyTypes` and `allowedKeyTypesByKind`.

Node.js 24.7 or later and Bun verify all five types. Cloudflare Workers need the `webcrypto_modern_algorithms` compatibility flag for ML-DSA-65.

## Development

| Command | What it checks |
| --- | --- |
| `pnpm typecheck` and `pnpm build` | All packages |
| `pnpm test` | Core and the CLI on Node.js |
| `pnpm test:bun` | Core and the CLI on Bun, and that both runtimes print the same bytes |
| `pnpm test:conformance` | The conformance vectors |
| `pnpm test:cloudflare` | The Cloudflare host in workerd, conformance vectors included |
| `pnpm test:rivet` | The Rivet host on a real local engine |
| `pnpm test:hosts` | The CLI against both hosts, which must give the same answers |
| `pnpm pack:smoke` | The four packed packages, installed outside the repository |
| `pnpm fuzz` and `pnpm bench` | See [`evals/`](evals/README.md) |
| `cargo test --locked --manifest-path reference/rust-verifier/Cargo.toml` | The Rust verifier, conformance vectors included |

## Security

[SECURITY.md](SECURITY.md) describes what Bedstone protects against, what it does not, and how to report a vulnerability.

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
