# `@bedstone/core`

The TypeScript implementation of the [Bedstone](https://bedstone.dev) protocol, version 0.3: verify, explain, and sync a signed artifact repository without trusting the host that serves it.

- **No runtime dependencies.** Strict ESM TypeScript on standard WebCrypto.
- **The same results everywhere.** Node 24.7 and Bun run one conformance suite and must print identical bytes.
- **Typed results.** An expected failure is `{ ok: false, error }` with a `code`, and never an exception.
- **No hidden clock.** Any function that depends on time takes it as an argument.

```bash
npm install @bedstone/core
```

## Create and verify a repository

```ts
import {
  createSigner,
  digestJson,
  encodeBundle,
  generateKeyPair,
  sha256Hex,
  signManifest,
  utf8Encode,
  verifyBundle,
  verifyRepository,
  type InceptionArtifact,
  type Result,
  type Unsigned,
} from "@bedstone/core";

function must<T>(result: Result<T>): T {
  if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message}`);
  return result.value;
}

const founder = must(await generateKeyPair("ml-dsa-65"));
const readme = utf8Encode("# Hello\n");
const sha256 = await sha256Hex(readme);
const tree = { "README.md": { sha256, size: readme.length, mode: "100644" } };

const unsigned: Unsigned<InceptionArtifact> = {
  version: "0.3",
  kind: "inception",
  signedAt: Date.now(),
  signers: [{ keyId: "founder" }],
  rpId: "example.com",
  allowedOrigins: ["https://example.com"],
  policy: {
    keys: { founder: { id: "founder", type: "ml-dsa-65", publicKey: founder.publicKey, roles: ["promoter", "steward"] } },
    promotionQuorum: { k: 1 },
  },
  tree,
  treeDigest: must(await digestJson(tree)),
};
const { artifact } = must(await signManifest(unsigned, [createSigner(founder)]));

const state = must(await verifyRepository([{ artifact }]));
const bundle = must(await encodeBundle(state, {
  logId: crypto.randomUUID().replaceAll("-", ""),
  blobs: new Map([[sha256, readme]]),
}));
const { result } = must(await verifyBundle(bundle, { expectedId: state.repoId, verifyBlobs: true }));
console.log(result.repoId, result.fingerprint.stateFingerprint);
```

`signers` is part of what is signed. Decide who signs before anyone does: a changed list is a different artifact.

## What is in it

| Area | Exports |
| --- | --- |
| Verify history, offline | `verifyRepository`, `verifyBundle`, `verifyCheckpoint` |
| Accept a new artifact | `verifyCandidate` with `nowMs`, then `appendArtifact` |
| Sync | `encodeBundle`, `encodeBundleLines`, `decodeBundle`, `applyDelta` |
| Fingerprints and checkpoints | `computeStateFingerprint`, `stateFingerprintAt`, `stateAt`, `buildCheckpoint` |
| Read | `timeline`, `annotations`, `resolveTree`, `diff`, `changes`, `blame`, `logEntries`, `evaluateStageGates`, `policyMatchesSource`, `explainArtifact` |
| Write a tree as a delta | `treeDeltaBetween` |
| Integrate | `buildIntegrateInput`, `disjointPaths`, `buildIntegratedStage`, and the `Integrator` type |
| Sign | `generateKeyPair`, `createSigner`, `signManifest`, `webauthnChallenge`, `ecdsaDerToP1363`, `ecdsaP1363ToDer` |
| Runtime support | `detectKeyTypeSupport`, `setCryptoProvider` |

A `BlobSource` is anything with `get(sha256)`, such as a `Map`. `verifyRepository`, `verifyCandidate`, and `applyDelta` check blobs when you pass one.

`appendArtifact` updates the state it is given. `applyDelta` returns a new replica and leaves the old one as it was.

Everything that reads a bundle takes `maxRecordBytes`, the longest record to hold in memory. It defaults to 64 MiB, and a longer record is `PayloadTooLarge`.

## Key types

`ml-dsa-65`, `ecdsa-p384`, `ecdsa-p256`, `ed25519`, and `webauthn-es256`. Each of the last four can be paired with an `ml-dsa-65` companion as one hybrid key.

Node 24.7 or later and Bun support all five. Cloudflare Workers need the `webcrypto_modern_algorithms` compatibility flag for `ml-dsa-65`. Call `detectKeyTypeSupport()` at startup to find out. A runtime that lacks an algorithm returns `UnsupportedAlgorithm`, which says nothing about whether the signature is valid.

Core ships no cryptography of its own beyond WebCrypto. Where a runtime lacks a key type, such as `ml-dsa-65` in a browser, you can supply a verifier for it:

```ts
import { setCryptoProvider } from "@bedstone/core";

setCryptoProvider({
  verify(keyType, publicKey, signature, message) {
    if (keyType !== "ml-dsa-65") return undefined; // not implemented here
    return myMlDsa65.verify(publicKey, signature, message);
  },
});
```

WebCrypto always comes first. The provider is asked only for what WebCrypto cannot verify, and only after the key and the signature passed every static check. It decides whether such a signature is valid, so use a verifier you trust. The setting holds for the whole module.

## Errors

`errorClass(code)` separates a rejected artifact (`protocol_rejection`) from missing evidence (`evidence_missing`), a runtime that lacks an algorithm (`environment`), a host's own refusal (`host_refusal`), and sync trouble (`sync_integrity`). `errorHttpStatus(code)` gives the status a host answers with.

## Tool catalog

`@bedstone/core/tools.json` holds JSON Schemas for the operations, the signed artifacts, and every result:

```ts
import catalog from "@bedstone/core/tools.json" with { type: "json" };
```

## Links

- [Protocol specification](https://github.com/IntentionalitySoftware/bedstone/blob/main/specs/v0.3.md)
- [Conformance suite](https://github.com/IntentionalitySoftware/bedstone/tree/main/conformance/v0.3)
- [Documentation](https://bedstone.dev)
- License: MIT
