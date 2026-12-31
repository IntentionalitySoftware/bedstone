# Bedstone reference verifier (Rust)

A standalone Rust implementation of Bedstone v0.2 verification. It shares no code with `@bedstone/core` and exists to show that the protocol can be implemented from its published rules. It passes all 60 vectors in [`conformance/v0.2`](../../conformance/v0.2/README.md).

It verifies and explains repositories. It does not sign, store, or serve them.

## Run

Rust 1.88 or later is required.

```sh
# From the repository root
cargo test --manifest-path reference/rust-verifier/Cargo.toml

# Print the pass count
cargo test --manifest-path reference/rust-verifier/Cargo.toml --test conformance -- --nocapture

# Print the evaluated result of every vector, or of one
cargo run --manifest-path reference/rust-verifier/Cargo.toml -- conformance/v0.2/vectors.json [vector-id]
```

The conformance test reads `vectors.json` directly and compares each complete result, including digests, error codes, and `explain` payloads. It skips only `terminalMustContain`, which checks the TypeScript CLI's terminal rendering.

## Layout

| Module | Responsibility |
| --- | --- |
| `jcs`, `digest` | RFC 8785 canonical JSON and SHA-256 digests |
| `bundle` | Canonical NDJSON decoding |
| `manifest` | Artifact, policy, certificate, and checkpoint schemas |
| `keys`, `signature` | Key parsing, Ed25519, and WebAuthn ES256 |
| `state` | Log replay and rules V0–V6, including delegation and emergency revocation |
| `gates` | Approval gate evaluation |
| `checkpoint` | Signed checkpoints and client pins |
| `diff`, `explain` | Bounded diffs and `explain` results |
| `vector` | Maps conformance vectors onto the API |

## Known differences

Two kinds of JSON file produce a different `explain` diff here than in `@bedstone/core`. Neither affects whether a repository verifies.

- A number too large for a double, such as `1e999`: core reports it as `null`.
- An unpaired surrogate escape, such as `"\ud800"`: core copies it into the result, which strict JSON parsers then reject.

This verifier shows a text patch in both cases.

An artifact with more than one fault can also fail with a different error code, because the order of some checks is unspecified.

## Library use

```rust
use bedstone_verifier::{Bundle, Mode, verify_repository};

let bundle = Bundle::decode(&bytes)?;
let state = verify_repository(&bundle.artifacts, Some(expected_id), Mode::Offline, Some(&bundle.blobs))?;
```

Pass an `expected_id` obtained from a trusted source. The identity in a bundle's own header is only as trustworthy as the bundle.
