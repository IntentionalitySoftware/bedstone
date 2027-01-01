# Bedstone reference verifier (Rust)

A standalone Rust implementation of Bedstone v0.3 verification, written from [`specs/v0.3.md`](../../specs/v0.3.md) alone. It shares no code with `@bedstone/core` and exists to show that the protocol can be implemented from its published rules.

It verifies, compares, and explains repositories, and applies delta bundles. It does not hold keys, sign, store, or serve them. It reads v0.3 only.

## Run

Rust 1.88 or later is required.

```sh
# From the repository root
cargo test --manifest-path reference/rust-verifier/Cargo.toml

# Print the conformance pass count
cargo test --manifest-path reference/rust-verifier/Cargo.toml --test conformance -- --nocapture
```

The conformance test runs every vector of `conformance/v0.3/vectors.json` and compares complete results. When that file is not in the checkout, the test says so and passes without checking anything.

The other tests need no fixtures from outside this folder. `tests/seeds` holds the BEDS-61 signature vectors. The remaining tests build and sign their own repositories from fixed seeds.

## Command line

Every result is one line of canonical JSON on stdout, so the output of two implementations can be compared byte for byte.

```sh
bedstone-verifier vectors <vectors.json> [vector-id]
bedstone-verifier eval <category> [--bundle <file>] [--base <file>] [--input <json|@file|->]
bedstone-verifier serve [fixture-root]
```

| Command | Use |
| --- | --- |
| `vectors` | Prints `{"actual","id"}` for each vector of a suite, or for one |
| `eval` | Evaluates one request and prints `{"ok":true,…}` or `{"errorCode","ok":false,…}` |
| `serve` | Reads one request per line on stdin and prints one response per line, so a fuzzer pays for one process |

A `serve` request is `{ id?, category, bundle? | fixture?, input }`, where `bundle` is the text of a bundle and `fixture` a path under `fixture-root`. Categories and inputs are those of §22.2, where `sync` also accepts `baseBundle` in place of `baseFixture`.

One category is not in the specification. `replay` submits `input.artifacts` one at a time, each as a JSON value or as raw text, and reports for each the error code or the digest and the state fingerprint. A rejected artifact leaves the state unchanged. `nowMs` makes every submission live. This is the comparison §22.4 asks for.

The exit status is 0 when every request was evaluated, whatever its result, and 2 when one could not be. Such a request gets `{"harnessError":…}` from `serve`.

## Layout

| Module | Responsibility |
| --- | --- |
| `json`, `jcs`, `fields` | Strict JSON, RFC 8785 canonical form, and member grammars (§2) |
| `crypto`, `webauthn` | The five key types, hybrid keys, and passkey assertions (§3) |
| `policy`, `manifest` | Static rules of policies and artifacts (§4, §5) |
| `state` | Replayed state, durable order, and fingerprints (§6, §13, §14) |
| `verify` | The check order of §7, with delegation, revocation, records, and ref modes |
| `gates` | Approval gates and promotion quorums (§8) |
| `checkpoint`, `bundle` | Checkpoints, bundles, and delta sync (§15, §16) |
| `timeline`, `history` | Timeline, diff, and blame (§17, §18) |
| `changes`, `explain` | File changes and `explain` (§19) |
| `vector` | Maps requests onto the API (§22.2) |

## Library use

```rust
use bedstone_verifier::bundle::VerifyOptions;
use bedstone_verifier::{Bundle, verify_bundle};

let bundle = Bundle::decode(&bytes)?;
let options = VerifyOptions { expected_id: Some(expected_id), ..VerifyOptions::default() };
let verified = verify_bundle(&bundle, options)?;
println!("{}", verified.result);
```

Pass an `expected_id` obtained from a trusted source. The identity in a bundle's own header is only as trustworthy as the bundle.
