# `@bedstone/cloudflare`

A [Bedstone](https://bedstone.dev) v0.3 host for Cloudflare Workers. Each repository is one Durable Object with a SQLite database. Large blobs go to R2. The host serves every HTTP route of §21.1 of the [specification](https://github.com/IntentionalitySoftware/bedstone/blob/main/specs/v0.3.md), and everything it says about a repository can be recomputed from an exported bundle with `@bedstone/core`.

## Install

```bash
npm install @bedstone/cloudflare @bedstone/core
```

## Set up

`src/worker.ts`:

```ts
export { BedstoneDO, default } from "@bedstone/cloudflare/worker";
```

`wrangler.toml`:

```toml
name = "bedstone"
main = "src/worker.ts"
compatibility_date = "2025-05-01"
compatibility_flags = ["webcrypto_modern_algorithms"]

[[durable_objects.bindings]]
name = "BEDSTONE_DO"
class_name = "BedstoneDO"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["BedstoneDO"]

[[r2_buckets]]
binding = "BEDSTONE_BLOBS"
bucket_name = "bedstone-blobs"

# Optional: one message for each accepted artifact
[[queues.producers]]
binding = "BEDSTONE_EVENTS"
queue = "bedstone-events"
```

In a TypeScript project, the types of this package name the globals of the Workers runtime, such as `DurableObjectNamespace` and `R2Bucket`. Install `@cloudflare/workers-types` and name it in `tsconfig.json`, or the compiler reports them as unknown:

```json
{ "compilerOptions": { "lib": ["ES2023"], "types": ["@cloudflare/workers-types"] } }
```

**The `webcrypto_modern_algorithms` flag is required.** ML-DSA-65 needs it, on workerd 1.20260929.1 or later. Without it the host still runs, reports `ml-dsa-65: false` in `GET /health`, and refuses artifacts that need that key type with `UnsupportedAlgorithm` (501). It never calls their signatures invalid.

Then set the secret that access tokens are signed with, at least 32 bytes:

```bash
wrangler secret put BEDSTONE_TOKEN_HMAC_SECRET
```

### Settings

| Name | Purpose |
| --- | --- |
| `BEDSTONE_TOKEN_HMAC_SECRET` | Secret of `hs256` access tokens. With it the host also serves `POST /tokens`. |
| `BEDSTONE_TOKEN_ED25519_PUBLIC_KEY` | Public key of `ed25519` access tokens, in base64url. The private key stays with the issuer. |
| `BEDSTONE_CHECKPOINT_KEYS` | Secret. JSON array of `{ keyId, type, privateKey, companionPrivateKey? }`, with PKCS #8 keys in base64url. The host signs a checkpoint when these keys meet the quorum of the `checkpointPolicy`. |
| `BEDSTONE_RESOURCE_LIMITS` | JSON object with configuration keys of §21.6, for example `{"maxOpenStagesPerRepo":500}`. A malformed value makes every route except `/health` answer 500. Defaults are never substituted. |
| `BEDSTONE_EDGE_BLOB_CACHE` | `"true"` keeps blobs from R2 in the cache of the data center, for at most one day. Off by default. |
| `BEDSTONE_RATE_LIMITER` | Optional rate limiting binding, asked once for each authenticated request except `POST /artifacts`. |

## Repositories

A repository lives under `/repos/{repo}/`. `{repo}` is its `RepoId`, or an alias that matches `^[a-z0-9][a-z0-9-]{0,62}$`. A repository created under an alias answers to its `RepoId` too, for tokens and for paths. The host holds each repository once: creating it again under another name is refused with `DuplicateArtifact` (409).

To create one, upload the blobs of the inception artifact with `PUT /blobs`, then send the artifact to `POST /inception`. Uploads work before the repository exists. So does `GET /resources` at the root of the host, which then reports that nothing is used; under `/repos/{repo}/` it is `NotFound` (404) until the repository exists.

## Access tokens

Every route except `GET /health` needs `Authorization: Bearer <token>`. The Worker checks the token before it opens a Durable Object, so a stranger cannot create a database.

```ts
import { issueTokenHs256 } from "@bedstone/cloudflare/tokens";

const now = Date.now();
const token = await issueTokenHs256(
  { repoKey: "my-repo", subject: "ci", scopes: ["read", "stage"], issuedAt: now, expiresAt: now + 3_600_000 },
  secret,
);
```

- A token is for one repository, by `repoKey` (the name in the path), by `repoId`, or by both. To create a repository under an alias it needs `repoKey`.
- The scopes are `read`, `stage`, `approve`, `record`, `promote`, `telemetry`, and `admin`. None contains another. An `admin` token can collect, rebuild, erase, and issue tokens, and cannot read, upload, or submit.
- `refs` and `pathPrefixes` confine a token further (§21.8). With `pathPrefixes`, a stage, commit, or promotion must also build on an artifact of a listed ref. One that builds on anything else is `Forbidden`, exactly as if the digest did not exist, so a confined token learns nothing about other refs.
- `issueTokenHs256` and `issueTokenEd25519` throw on input that can never make a token: a `TypeError` for a malformed claim, and a `HostConfigError` for a secret under 32 bytes. `createToken` of `@bedstone/rivet` returns a `Result` for the same mistakes, so wrap the call if you issue tokens from input you do not control.

Tokens limit who may use the host. They never stand in for a signature.

## What it guarantees

- **One order.** Artifacts are appended one at a time. An artifact, its projections, the new state fingerprint, and its outbox event are written in one transaction.
- **Containment first.** A `revocation` or a `policy` is never refused for a rate, a quota, or the storage budget, has its own operation slots, and goes ahead of other waiting writes. Ordinary writes stop where the recovery reserve begins, a delegation among them, and `capacityBand` is `critical` from there. A promotion may use three quarters of the reserve.
- **R2 never holds up the log.** The host asks R2 about blobs while other writes proceed, then verifies the artifact again if the log changed.
- **Collection changes no conclusion.** Only stages that are not durable and have expired are collected, together with what depends on them. A stage waits while an unexpired stage integrates it. Every past fingerprint stays the same.
- **Reads are bounded.** Answers, and the blobs read to compute them, count against `maxInFlightBytes`. `maxDiffChanges`, `maxDiffJsonBytes`, and `maxDiffPatchBytes` are the most that a `GET /diff?content=true` or `GET /explain` may ask for; more is `PayloadTooLarge` (413). One `GET /stages` looks at 1,000 stages at most, so follow `nextAfterSeq` until it is absent, even after a short page.
- **Projections are disposable.** `POST /verify-and-rebuild` verifies the log offline, rebuilds every projection and the search index, and names the projections it had to repair. It changes nothing when the log or a blob is damaged.

Blobs up to `inlineBlobMaxBytes` (256 KiB by default) are stored in SQLite. Search covers only those, and says `partial: true` when the tree has files it could not search.

## Erasing a repository

`POST /erase` with `{ "repoId": "…" }` and an `admin` token removes the log, every projection, and every blob in R2. Only `{ repoId, erasedAt }` is kept, and every later request answers `RepositoryErased` (410).

Three things to know if you erase for legal reasons:

- Cloudflare keeps point-in-time recovery data of a Durable Object for up to 30 days. The host cannot clear it.
- If R2 is unavailable, the repository is erased at once and the host repeats the deletion of its objects until it works.
- Copies in the edge cache can no longer be requested. The host deletes those of the data center that runs the erasure. Those of other data centers, which it cannot reach, expire within a day.

## Events

With `BEDSTONE_EVENTS` bound, the host sends `{ repoKey, logId, seq, kind, digest, changedRefs, stateFingerprint }` for each accepted artifact, at least once and in no guaranteed order. To send them elsewhere, extend `BedstoneDO` and override `outboxSink()`.

## Entry points

| Entry point | Contents |
| --- | --- |
| `@bedstone/cloudflare/worker` | The Worker as default export, and `BedstoneDO` |
| `@bedstone/cloudflare/tokens` | `issueTokenHs256`, `issueTokenEd25519`, `verifyToken` |
| `@bedstone/cloudflare` | All of the above, with `DEFAULT_LIMITS` and the types |

## License

MIT
