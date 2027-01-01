# Evals

Fuzzers and benchmarks for Bedstone v0.3. Run `pnpm build` first.

| Command | What it does | Options |
| --- | --- | --- |
| `pnpm fuzz` | Mutates the valid bundles of `conformance/v0.3` and verifies each one in Node, in Bun, and in workerd. The three must give the same result, none may throw, and a change that is still accepted must not change the repository or its state. | `--seed <n>`, `--cases <n>` (10,000) |
| `pnpm fuzz:smoke` | The same with 1,000 cases. CI runs it. | `--seed <n>` |
| `pnpm fuzz:rust` | Grows random repositories and compares `@bedstone/core` with the Rust reference verifier (§22.4 of the specification). Needs Cargo. | `--seed <n>`, `--scenarios <n>` |
| `pnpm bench` | Times signatures, hashing, and bundle verification in Node, in Bun, and in workerd | `--batch-ms <n>` |
| `pnpm bench:host` | Times accepted writes against the Cloudflare host in a local workerd, as the log grows | `--artifacts <n>`, `--samples <n>` |

`workers/` holds the Worker that the suites run in. It is the Bedstone host with two more routes, and sets the `webcrypto_modern_algorithms` flag that ML-DSA-65 needs.
