# `@bedstone/rivet`

Hosts [Bedstone](https://bedstone.dev) v0.3 repositories in [Rivet Actors](https://rivet.dev): one actor and one SQLite database per repository. It provides scoped access tokens, approval gates, signed checkpoints, full-text search, delta sync, and realtime events.

Validity lives in the signed artifacts, not in this host. Anyone can export a repository as a bundle and verify it offline with `@bedstone/core`, `@bedstone/cli`, or the independent Rust verifier.

Version 0.3 does not read repositories, tokens, or requests of v0.2, and refuses to start on a v0.2 database.

## Install

```bash
npm install @bedstone/rivet @bedstone/core rivetkit
```

Requires Node.js 24.7 or later and `rivetkit` 3.1.3 or later in the 3.x line. The integration tests run against the real Rivet engine on Node.js 24.

### Match `rivetkit` to your engine

`rivetkit` and the Rivet engine must speak the same wire protocol, so choose the version by the engine you connect to:

| Rivet engine | Protocol | Install |
| --- | --- | --- |
| 3.1.2 (Rivet Cloud when last tested, December 2026) or 3.1.3 | 11 | `rivetkit@3.1.3`, pinned exactly |
| 3.1.4 or later | 14 | `rivetkit@3.1.4` or later (tested with 3.1.7) |

**A plain `npm install rivetkit` gets the newest version, which cannot connect to a protocol 11 engine.** The engine answers it with HTTP 500 and the actors never start. For those engines, run `npm install --save-exact rivetkit@3.1.3`. An engine reports its protocol as `envoyProtocolVersion` at `/metadata`.

If TypeScript reports a missing `@standard-schema/spec` module, install it as a dev dependency or turn on `skipLibCheck`. The types in `rivetkit` 3.1.7 import it without listing it as a dependency.

## Quickstart

```ts
import { createBedstoneActor } from "@bedstone/rivet";
import { setup } from "rivetkit";

export const registry = setup({
  use: {
    bedstone: createBedstoneActor({
      tokens: { hmacSecret: process.env.BEDSTONE_TOKEN_HMAC_SECRET! }, // at least 32 bytes
      broadcastEvents: true,
    }),
  },
});

registry.start();
```

To create a repository, upload the files of its signed inception artifact and then submit the artifact. Your backend issues the token. Clients only ever see the token, never the secret:

```ts
import { namedBlobs } from "@bedstone/core";
import { repoKeyForActor } from "@bedstone/rivet";
import { createToken } from "@bedstone/rivet/tokens";
import { createClient } from "rivetkit/client";
import type { registry } from "./registry.js";

const client = createClient<typeof registry>();

const key = ["my-repo"];
const token = await createToken(
  { repoKey: repoKeyForActor(key), subject: "backend", scopes: ["read", "promote"], ttlMs: 60_000 },
  { hmacSecret: process.env.BEDSTONE_TOKEN_HMAC_SECRET! },
);
if (!token.ok) throw new Error(token.error.message);

const repo = client.bedstone.getOrCreate(key, { params: { token: token.value } });
for (const { sha256 } of namedBlobs(inception)) {
  const put = await repo.putBlob(files.get(sha256)!);
  if (!put.ok) throw new Error(put.error.message);
}
const created = await repo.submitArtifact(inception);
if (!created.ok) throw new Error(created.error.message);
```

Expected failures are returned as `{ ok: false, error }`. They are never thrown.

## Access tokens

Every request except `GET /health` needs a token: in the connection `params` for actions, and as `Authorization: Bearer <token>` over HTTP. Tokens limit who may use the host. They never stand in for a signature.

- **A token is for one repository.** It names the repository with `repoKey` (from `repoKeyForActor(key)`), with `repoId`, or with both. Before the inception only `repoKey` can match, so a token to create a repository needs it.
- **No scope contains another.** `read` covers the reads, `stage`, `approve`, and `record` submit one kind of artifact each, and `promote` submits every other kind. `PUT /blobs` takes any of `stage`, `record`, and `promote`. `telemetry` reads the counters. `admin` collects, rebuilds, issues tokens, and erases, and can neither read nor submit.
- **`refs` and `pathPrefixes` confine a token further.** What the host cannot tell to be inside is refused. With `pathPrefixes`, a stage, commit, or promotion must also build on an artifact of a listed ref, and one that builds on anything else is `Forbidden` exactly as if the digest did not exist.

`tokens.hmacSecret` can be a list, so that you can rotate a secret: the first one signs and all of them verify. With `tokens.ed25519PublicKeys` the host verifies tokens whose private key it never sees. `POST /tokens` needs an `hmacSecret`, and never issues an `admin` token.

## HTTP API and actions

`repo.fetch(path, init)` serves the HTTP interface of the Bedstone v0.3 specification (§21.1). Each route has an action that returns the same value (§21.2).

| Route | Action |
| --- | --- |
| `POST /inception`, `POST /artifacts` | `submitArtifact(artifact)` |
| `PUT /blobs` or `PUT /blobs/:sha256`, `GET /blobs/:sha256` | `putBlob(bytes)`, `getBlob` |
| `GET /artifacts/:digest` | `getArtifact` |
| `GET /files`, `GET /files/*path`, `GET /log` | `listFiles`, `getFile`, `getLogEntries` |
| `GET /state`, `GET /fingerprint`, `GET /refs` | `getState`, `getFingerprint`, `getRefs` |
| `GET /stages`, `GET /stages/:digest/gates` | `getStages`, `getStageGates` |
| `GET /timeline`, `GET /blame`, `GET /explain` | `getTimeline`, `blame`, `explainArtifact` |
| `GET /diff`, `GET /diff?content=true` | `diff`, `changes` |
| `GET /search` | `search` |
| `GET /bundle`, `GET /checkpoint`, `GET /checkpoints` | `exportBundle`, `getCheckpoint`, `getCheckpoints` |
| `GET /health`, `GET /resources`, `GET /telemetry` | `getHealth`, `getResources`, `getTelemetry` |
| `POST /gc-stages`, `POST /verify-and-rebuild`, `POST /tokens`, `POST /erase` | `gcStages`, `verifyAndRebuild`, `createToken`, `erase` |

The body of a submission is the canonical JSON of the artifact with its signatures. Annotations on an artifact are `GET /timeline?kind=record&targetDigest=<digest>`.

The specification leaves some results open. This host and `@bedstone/cloudflare` return the same ones:

| Request | Value |
| --- | --- |
| A submission | `{ digest, seq, logId, stateFingerprint }` |
| `PUT /blobs` | `{ sha256, size }` |
| `GET /checkpoints` | `{ checkpoints, nextAfterVersion? }` |
| `POST /gc-stages` | `{ collectedStages, deletedBlobs }`, both counts |
| `POST /verify-and-rebuild` | `{ fingerprint, lastSeq, artifactCount, repaired }` |

**Send large blobs over HTTP.** RivetKit limits the size of action messages, and its default limit refuses an argument of 1 MiB. To move larger values through actions, raise `maxIncomingMessageSize` and `maxOutgoingMessageSize` in `setup()`.

### Serving repositories at your own URL

This handler works with any server that uses standard `Request` and `Response` objects:

```ts
async function serveRepository(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const match = /^\/repos\/([^/]+)(\/.*)$/.exec(url.pathname);
  if (match === null) return new Response("Not found", { status: 404 });
  const repo = client.bedstone.get([decodeURIComponent(match[1]!)]);
  return repo.fetch(new Request(new URL(match[2]! + url.search, url), request));
}
```

It uses `get`, not `getOrCreate`, so a stranger cannot create actors by guessing keys. `bedstone init --remote` therefore needs the actor to exist: create it in your backend first, with `getOrCreate(key)` and a call to `getHealth()`. The commands of `@bedstone/cli` then work with that URL:

```bash
export BEDSTONE_TOKEN=...
bedstone explain ref:main --remote https://example.com/repos/my-repo
```

`bedstone health` asks `/health` at the root of your server, not under `/repos/my-repo`, so add that route if you want to use it.

### Using the CLI through the Rivet gateway

`@bedstone/cli` also accepts gateway URLs, and keeps their query parameters on every request. Rivet serves an actor's HTTP API under `/request`, so add that to the path:

```ts
const gateway = new URL(await client.bedstone.get(["my-repo"]).getGatewayUrl());
gateway.pathname += "/request";
console.log(gateway.href); // Pass this to --remote, in quotes.
```

**A gateway URL can contain your Rivet token.** It can end up in shell history, process lists, and proxy logs, so use it for local work and administration only. For everyone else, serve repositories at your own URL as above.

## Realtime events

With `broadcastEvents: true`, connected clients receive `bedstone:event` after each accepted artifact:

```ts
const connection = client.bedstone.getOrCreate(["my-repo"], { params: { token } }).connect();
connection.on("bedstone:event", ({ seq, kind, digest, changedRefs }) => {});
```

An event is `{ repoKey, logId, seq, kind, digest, changedRefs, stateFingerprint }` and carries no content. A disconnected client misses events, so ask for what follows your last `seq` after reconnecting.

To connect, a token needs the `read` scope and neither `refs` nor `pathPrefixes`. Before each event the actor disconnects clients whose token has expired.

## Outbox

With an `outboxEmitter`, the host writes an event in the transaction that accepts each artifact, and hands it to `emit(event)` afterwards. An event whose `emit` throws or takes longer than 30 seconds is sent again later, also after a restart. The same holds for the broadcast to clients. The two are tracked apart, so trouble with one never keeps events from the other. Delivery is at least once and not always in order, so ignore an event whose `(logId, seq)` you have processed.

Once `maxPendingOutboxEvents` (50,000) are waiting, the host refuses writes other than policies and revocations until the emitter works again. Without an emitter and without `broadcastEvents` nothing is queued.

## Blob storage

Without a `blobStore`, every blob is stored in the actor's SQLite database. With one, blobs over `inlineBlobMaxBytes` (256 KiB) go to the store:

```ts
import { FsBlobStore } from "@bedstone/rivet/fs-blob-store";

createBedstoneActor({ tokens, blobStore: new FsBlobStore("/var/lib/bedstone/blobs") });
```

- `FsBlobStore` keeps files in a directory. Every machine that can run the actor must see the same directory. Files are readable only by the user that runs the actor, and symbolic links inside the directory are refused.
- `MemoryBlobStore` is for tests. It loses everything when the process exits.
- For S3 or another service, implement `BedstoneBlobStore`: `get`, `put`, `head`, and `delete`. Return a `version`, such as an ETag, so the host can skip reading blobs it has already checked.

Keys include the actor ID, so repositories can share a store. **Keep the store configured once it holds blobs**, because the host cannot read them without it.

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `tokens` | required | The keys that access tokens are checked with |
| `resourceLimits` | §21.6 of the specification | Budgets for sizes, rates, open stages, and storage. `GET /resources` shows the values in force |
| `blobStore` | none | Storage for large blobs |
| `checkpointSigners` | none | Signers by key ID. The host signs a checkpoint when these keys meet the `checkpointPolicy` of the active policy |
| `broadcastEvents` | `false` | Send `bedstone:event` |
| `outboxEmitter` | none | Receives an event for every accepted artifact |
| `now` | `Date.now` | The clock |

An unknown or mistyped limit throws `ResourceLimitsConfigError` when the actor is defined.

## Behavior worth knowing

- **Memory and start-up:** an actor keeps the state of its repository in memory and loads it when it wakes. See [Waking up](#waking-up).
- **Key types:** the host tests at start which key types the runtime can verify, and reports them in `GET /health`. It answers `UnsupportedAlgorithm` (501) for the others and never calls their signatures invalid.
- **Containment first:** a `revocation` or a `policy` is never refused for a rate or a quota, has operation slots and memory of its own, and goes ahead of other waiting writes. A part of the storage budget is kept for them and for promotions.
- **Refused submissions** count against the token that sent them, and not against the writes that all tokens share.
- **Retry `RateLimited` (429)** after `retryAfterMs`. Under a flood Rivet's own gateway can also answer 503 (`x-rivet-error: guard.service_unavailable`) before a request reaches the actor. Retry that with backoff too, for revocations as well.
- **Bounded reads:** answers, and the blobs read to compute them, count against `maxInFlightBytes`. `maxDiffChanges`, `maxDiffJsonBytes`, and `maxDiffPatchBytes` are the most that `changes` and `explainArtifact` may be asked for; more is `PayloadTooLarge` (413). One `getStages` looks at 1,000 stages at most, so follow `nextAfterSeq` until it is absent, even after a short page.
- **Collection:** expired stages that nothing durable and no unexpired stage refers to, and uploads that no artifact names, are removed on a schedule. A collected stage answers `StageCollected` (410) from then on. No fingerprint changes.
- **Repair:** `POST /verify-and-rebuild` verifies the log and its blobs, writes every projection and the search index again, and names the tables it had to repair. It changes nothing when the log does not verify.
- **Search** covers blobs in the database, and says `partial: true` when the tree has files it could not search.
- **Erasing:** `POST /erase` removes the log, its projections, and its blobs for good. Only the repository ID and the time are kept. A bundle that is being sent ends early, and the blobs it held are deleted then. Backups of the Rivet engine's storage are outside its reach.

## Waking up

An actor that wakes reads its whole log from SQLite. It does not verify the log again when its `verified_log` marker shows that this version of the package, with the installed version of `@bedstone/core`, already verified or accepted exactly these rows. The marker holds both versions, `logId`, `lastSeq`, the state fingerprint, and a SHA-256 digest over every stored row. If any of them differs, and after an upgrade of either package, the actor verifies the log in full. `POST /verify-and-rebuild` always does.

Time from a request to a sleeping actor until its answer, on one development machine with the local engine, Ed25519 signatures, and two files per tree (median of five):

| Artifacts | With the marker | Full verification |
| --- | --- | --- |
| 501 | 51 ms | 525 ms |
| 2,001 | 156 ms | 1,854 ms |
| 8,001 | 356 ms | 6,493 ms |

A revocation sent to the sleeping actor with 8,001 artifacts was accepted after 359 ms.

- **A wake is still linear in the length of the log,** at about 45 µs for each small artifact here. Most of that is reading rows from the engine's storage. Large trees written in full and post-quantum signatures make the rows larger and the wake slower.
- **Plan for the first wake after an upgrade** of this package or of `@bedstone/core`, which verifies in full, at about 0.8 ms for each small artifact here and several times that for hybrid keys or large trees. RivetKit ends an action after 300 seconds. Measure a repository with hundreds of thousands of artifacts before you upgrade it.
- **The marker finds damage, and not an attacker.** Whoever can write to the actor's database can also write a matching marker. To check a host that you do not trust, export a bundle and verify it elsewhere.

## Links

- Documentation: [https://bedstone.dev](https://bedstone.dev)
- Repository: [IntentionalitySoftware/bedstone](https://github.com/IntentionalitySoftware/bedstone)
- License: MIT
