# `@bedstone/core`

Zero-dependency TypeScript core for [Bedstone](https://bedstone.dev) cryptographic artifact repositories.

> **Core invariant:** Validity lives in the signed artifact DAG, not the host. Any consumer can verify a repository from its signed `inception` artifact without trusting the hosting platform.

## Guarantees

- **Zero runtime dependencies** — pure strict ESM TypeScript using standard WebCrypto (`crypto.subtle`).
- **Cross-runtime parity** — runs identically on Node 24+, Bun, Cloudflare Workers, and modern browsers.
- **Explicit typed errors** — returns discriminated `Result<T, BedstoneError>` values (no Effect, no exception-driven control flow).

## Install

```bash
npm install @bedstone/core
# or
pnpm add @bedstone/core
```

## Quickstart

```ts
import {
  FORMAT_VERSION,
  computeTreeDigest,
  createMemoryBlobStore,
  decodeBundle,
  encodeBundle,
  generateEd25519KeyPair,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  verifyRepository,
  type InceptionManifestUnsigned,
} from "@bedstone/core";

const founder = await generateEd25519KeyPair();
const blobs = createMemoryBlobStore();

const readmeBytes = utf8Encode("# Hello Bedstone\n");
const readmeSha = await sha256Hex(readmeBytes);
await blobs.put(readmeSha, readmeBytes);

const initialTree = {
  "README.md": { sha256: readmeSha, size: readmeBytes.byteLength, mode: "100644" },
};
const treeDigest = await computeTreeDigest(initialTree);
if (!treeDigest.ok) throw new Error(treeDigest.error.message);

const unsignedInception: InceptionManifestUnsigned = {
  format: FORMAT_VERSION,
  kind: "inception",
  signed_at: Date.now(),
  rp_id: "example.com",
  allowed_origins: ["https://example.com"],
  policy: {
    signers: {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: founder.publicKeyBase64Url,
        roles: ["promoter", "steward", "contributor", "stage", "approver"],
      },
    },
    promotionQuorum: { k: 1, roles: ["promoter"] },
  },
  initial_tree: initialTree,
  tree_digest: treeDigest.value,
};

const sig = await signArtifactEd25519(
  founder.privateKey,
  "founder",
  unsignedInception,
);
if (!sig.ok) throw new Error(sig.error.message);

const inception = { ...unsignedInception, signatures: [sig.value] };

const verified = await verifyRepository({
  artifacts: [inception],
  ports: { blobs },
});
if (!verified.ok) throw new Error(verified.error.message);

const bundle = await encodeBundle({
  artifacts: [inception],
  blobs,
});
if (!bundle.ok) throw new Error(bundle.error.message);

const decoded = await decodeBundle(bundle.value);
console.log(verified.value.bedstoneId, decoded.ok);
```

### Declarative Tool Catalog (`tools.json`)

Import the JSON Schema tool catalog directly for CLI, MCP, or agent integrations:

```ts
import toolCatalog from "@bedstone/core/tools.json" with { type: "json" };

console.log(toolCatalog.title, toolCatalog.tools.length);
```

## Package Entrypoints

| Entrypoint | Contents |
| --- | --- |
| `@bedstone/core` | RFC 8785 JCS, WebCrypto (`SHA-256`, `Ed25519`, WebAuthn `ES256`), V0–V7 verification engine, 1-hop delegation certificates, scoped approval gates, GC-safe TUF-style checkpoints, pure reducer, deterministic tree diff, and streaming NDJSON bundle codec. |
| `@bedstone/core/tools.json` | Declarative JSON Schema catalog of Bedstone operations and signed manifest schemas. |

## Links

- Documentation: [https://bedstone.dev](https://bedstone.dev)
- Repository: [IntentionalitySoftware/bedstone](https://github.com/IntentionalitySoftware/bedstone)
- License: MIT
