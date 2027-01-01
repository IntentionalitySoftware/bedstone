# Bedstone v0.3 conformance suite

Two implementations that are given the same history and the same inputs must reach the same conclusions. This suite is how that is checked. It is for anyone who writes a Bedstone verifier, in any language.

[`specs/v0.3.md`](../../specs/v0.3.md) is the oracle. An expected value is correct because the specification says so, not because an implementation produced it. When an implementation disagrees with a vector, check the vector against the text first, and resolve any ambiguity in the specification before you change either one.

## Contents

| Path | Content |
| --- | --- |
| `vectors.json` | `{ schemaVersion: 2, protocolVersion: "0.3", description, vectors }` |
| `fixtures/*.ndjson` | The bundles that vectors read. Some are malformed on purpose. |
| `keys/test-keys.json` | Public keys of the signers in the fixtures. Their private keys come from public seeds, so never use one. |
| `keys/interop-probe.json` | Signatures made by Node, Bun, workerd, and Rust, and malformed variants of them |
| `keys/known-answers.json` | Published inputs for ML-DSA-65 (NIST ACVP and Wycheproof), ECDSA (RFC 6979), and Ed25519 (RFC 8032), each with its source |

## Vectors

```json
{ "id": "…", "category": "…", "description": "…", "fixture": "fixtures/….ndjson", "input": {}, "expected": { "ok": true } }
```

`expected` is `{ "ok": true, … }` with the members of the complete result, or `{ "ok": false, "errorCode": "…" }`. Compare all of it, in canonical form, with one exception: `evidenceGaps[].message` in an `explain` result is free text (§19.4). Check that it is a non-empty string and do not compare its wording. An error also carries the detail that §20 makes normative:

| Code | Detail |
| --- | --- |
| `QuorumNotMet` | `reason`, and when present `required`, `achieved`, `stageDigest`, `evaluatedPolicy`, `unmetGates`, `nextActions` |
| `ReferenceUnresolved` | `digest` |
| `BlobUnavailable` | `sha256` |

§22.2 defines the input and the result of each category. These points are easy to miss:

- **No vector reads a clock.** Time is always an input. `accept`, and `promote_error` with `nowMs`, are live. Everything else is offline.
- **`accept`, `promote_error`, and the read categories** start from the state of the fixture, which verifies offline. With `verifyBlobs`, blobs come from the fixture.
- **`checkpoint`** verifies the last checkpoint record of the fixture against the state at `atSeq`. The fixture may hold a log that the checkpoint does not match, so decode it and verify its artifacts without verifying its checkpoint. An element of `intermediates` that is a string is raw text.
- **`durable` with `collect`** discards the named stages, every stage that integrates one of them, and the approvals and ephemeral records that target any of these (§13.3). Every `seq` stays as it was.
- **`sync`** builds the replica from `baseFixture`, sets its cursor and pin from the input, and applies `fixture`. With `verifyBlobs`, the blobs of `baseFixture` are the replica's own (§16.5). With `reads`, each of them is then answered from the replica, without blobs, and the answers are in `reads` of the result.
- **`export`** cuts the delta after `sinceSeq` from the state of the fixture, with its `logId`, `blobs: "none"`, and no checkpoint. `bundle` is the exact text.
- **`explain`** uses `source: "bundle"` unless the input has a `source`. Blobs are available when the header of the fixture says `blobs: "all"`. Some inputs also carry `expectedId` or `checkpoint`, as §19.1 defines them. `checkpoint` is the caller's statement: do not derive it from the checkpoint records of the fixture.
- **`changes`** compares any two trees of the fixture (§18.4). Blobs are available under the same condition as for `explain`.
- **`policy_source`** compares the active policy of `fixture` with the log in `sourceFixture` (§4.8). Both verify offline.
- **`crypto`** works below the artifact layer. `message` is verified as it is, and `digest` through the signing input of §3.4.

## Run it

The TypeScript runner needs only the built core package:

```bash
corepack pnpm --filter @bedstone/core build
node packages/core/scripts/run-conformance.mjs
bun packages/core/scripts/run-conformance.mjs
node packages/core/scripts/cross-runtime-parity.mjs   # Node and Bun, compared byte for byte
```

The Rust verifier runs the same suite, and a fuzzer compares both implementations on random repositories (§22.4):

```bash
cargo test --locked --manifest-path reference/rust-verifier/Cargo.toml --test conformance
cargo build --locked --release --manifest-path reference/rust-verifier/Cargo.toml
node --no-warnings packages/core/scripts/differential-fuzz.mjs --scenarios 5000
```

## Generate it

```bash
node --no-warnings scripts/generate-conformance-v03.mjs
```

The vectors are defined in `packages/core/scripts/vectors/`. Each states by hand what the specification requires, and the generator writes nothing if the implementation disagrees with any of them.

Keys and digests are the same on every run. ML-DSA-65 and ECDSA signatures are randomized, so signature bytes change. Generate once, review, and commit: a test run never regenerates the suite.
