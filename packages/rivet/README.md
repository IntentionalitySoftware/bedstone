# `@bedstone/rivet`

Hosts [Bedstone](https://bedstone.dev) repositories in [Rivet Actors](https://rivet.dev): one actor and one SQLite database per repository. It provides scoped capability tokens, approval gates, signed checkpoints, full-text search, and realtime events.

Validity lives in the signed artifacts, not in this host. Anyone can export a repository as a bundle and verify it offline with `@bedstone/core`, `@bedstone/cli`, or the independent Rust verifier.

## Install

```bash
npm install @bedstone/rivet @bedstone/core rivetkit
```

Requires Node.js 24 or later and `rivetkit` 3.1.3 or later in the 3.x line. The integration tests run against the real Rivet engine on Node.js 24.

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
      tokenVerifier: { hmacSecret: process.env.BEDSTONE_TOKEN_HMAC_SECRET! },
      broadcastEvents: true,
    }),
  },
});

registry.start();
```

> **Set `tokenVerifier` in production.** Without it, the actor accepts requests that carry no token. Artifacts still need valid signatures, but anyone who can reach the actor can read the repository.

Create a repository by submitting its signed inception artifact. Your backend signs the token, and clients only ever see the token:

```ts
import { repoKeyForActor } from "@bedstone/rivet";
import { signCapabilityToken } from "@bedstone/rivet/tokens";
import { createClient } from "rivetkit/client";
import type { registry } from "./registry.js";

const client = createClient<typeof registry>();

const key = ["my-repo"];
const token = await signCapabilityToken(
  { bedstoneId, repoKey: repoKeyForActor(key), scopes: ["read", "promote"], keyId: "backend", ttlMs: 60_000 },
  { hmacSecret: process.env.BEDSTONE_TOKEN_HMAC_SECRET! },
);
if (!token.ok) throw new Error(token.error.message);

const repo = client.bedstone.getOrCreate(key);
const created = await repo.submitArtifact({ artifact: inception, blobs, token: token.value });
if (!created.ok) throw new Error(created.error.message);
```

Expected failures are returned as `{ ok: false, error }`. They are never thrown.

### Bind tokens to an actor key

A token always names a repository id (`bedstoneId`). Until an actor has an inception it has no id to compare with, so a `promote` token for repository A could submit A's inception under a different, unused actor key. The optional `repoKey` prevents that: the actor refuses a token whose `repoKey` is not its own with `403 BindingMismatch`, before and after the inception.

`repoKeyForActor(key)` gives the value to sign. For a key with one part it is that part.

**If several tenants share a deployment, set `requireRepoKeyBinding: true`.** The actor then also refuses tokens without a `repoKey`. It is off by default so that existing tokens keep working.

`keyId` names the key that signed a token, not its holder. Many tokens can share one, and rate limits that apply to one token holder do not depend on it.

## Actions

Every action takes one object with an optional `token`. Unknown fields and wrong types are refused.

| Action | Scope |
| --- | --- |
| `submitArtifact` | `stage` for stages, `append` for notes, tickets, alerts, and approvals, `promote` for the rest |
| `putBlob` | `stage`, `append`, or `promote` |
| `getBlob`, `getFile`, `listFiles`, `getState`, `getHistory`, `getStages`, `getStageGates`, `getCheckpoint`, `search`, `explainArtifact`, `exportBundle` | `read` |
| `getResources` | `read` or `telemetry` |
| `gcStages`, `verifyAndRebuild` | `promote` |
| `getProposalActivity`, `purgeTelemetry` | `telemetry` |

`explainArtifact` and `verifyAndRebuild` verify the whole repository each time, so their cost grows with its history.

**Send large blobs over HTTP, above all from 2 MiB up.** Use `PUT /blobs` and `GET /blobs/:sha256`. In our tests HTTP carried 31 MiB in both directions, and read a 2 MiB file 1.75 times (over a WAN) to 7 times (locally) faster than an action. RivetKit also limits the size of action messages, and its default limit refuses an argument of 1 MiB. To move larger values through actions, raise `maxIncomingMessageSize` and `maxOutgoingMessageSize` in `setup()`.

## HTTP API

The actor serves HTTP through `repo.fetch(path, init)`, with the token in `Authorization: Bearer <token>`:

| Route | Purpose |
| --- | --- |
| `POST /artifacts` (or `/inception`) | Submit a signed artifact: `{ artifact, blobs? }`, with blobs in base64url |
| `PUT /blobs`, `GET /blobs/:sha256` | Upload and read blobs |
| `GET /refs`, `GET /state`, `GET /tree?ref=` | Current heads, state, and file tree |
| `GET /files?ref=&prefix=&inline=`, `GET /files/:path?ref=` | List and read files |
| `GET /history`, `GET /diff?from=&to=`, `GET /search?q=` | Log, tree diff, and full-text search |
| `GET /stages?status=&ref=&limit=&cursor=`, `GET /stages/:digest/gates` | Proposals and their approval status |
| `GET /checkpoint`, `GET /bundle` | Latest signed checkpoint, and the offline-verifiable export |
| `POST /gc-stages`, `POST /verify-and-rebuild` | Maintenance |
| `GET /outbox`, `POST /drain-outbox?limit=&acknowledgeWithoutSink=&deadLetters=` | Events waiting for `outboxEmitter`, and their delivery (see [Outbox](#outbox)) |
| `GET /resources` (or `/health`) | Storage use and limits |
| `GET` or `DELETE /telemetry/proposal-activity` | Observer telemetry |

`/refs`, `/tree`, `/files/:path`, `/blobs/:sha256`, `/checkpoint`, and `/bundle` send an `ETag` and answer `If-None-Match` with `304`. Blob responses are `Cache-Control: private`.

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

It uses `get`, not `getOrCreate`, so a stranger cannot create actors by guessing keys. `@bedstone/cli` works with that URL:

```bash
bedstone explain main --remote https://example.com/repos/my-repo --token "$BEDSTONE_TOKEN"
```

### Using the CLI through the Rivet gateway

`@bedstone/cli` also accepts gateway URLs, and keeps their query parameters on every request. Rivet serves an actor's HTTP API under `/request`, so add that to the path:

```ts
const gateway = new URL(await client.bedstone.get(["my-repo"]).getGatewayUrl());
gateway.pathname += "/request";
console.log(gateway.href); // Pass this to --remote, in quotes.
```

**A gateway URL can contain your Rivet token.** The CLI leaves it out of its own error messages, but the URL can still end up in shell history, process lists, and proxy logs. Use it for local work and administration. For everyone else, serve repositories at your own URL as above: the Rivet token stays on your server, and the Bedstone token travels in the `Authorization` header.

## Realtime Events

With `broadcastEvents: true`, connected clients receive `bedstone:event` after each committed artifact. When tokens are required, connect with a `read` token:

```ts
import type { BedstoneRealtimeEvent } from "@bedstone/rivet";

const connection = client.bedstone.getOrCreate(["my-repo"], { params: { token } }).connect();
connection.on("bedstone:event", (event) => {
  const { kind, digest, ref, stageDigest, checkpointVersion } = event as BedstoneRealtimeEvent;
});
```

Events never contain file contents, comments, summaries, or signer names. A disconnected client misses events, so read `/history` after reconnecting. For at-least-once delivery, use the [outbox](#outbox).

When tokens are required, opening a connection with `.connect()` takes a valid token for this repository with `read` scope. Tokens without `read`, such as a `stage` token, still work for plain action calls and HTTP requests. Before each event the actor checks every connection's token again and disconnects those that have expired or whose key was withdrawn, so reconnect with a fresh token.

## Outbox

With an `outboxEmitter`, every commit also queues an event in the database, and `POST /drain-outbox` (scope `promote`) hands the queued events to the emitter. **Nothing drains the queue on its own, so call that route on a schedule.** Once `maxPendingOutboxEvents` (50,000 by default) are waiting, the host refuses ordinary writes until it is drained.

Without an `outboxEmitter` nothing is queued, so there is nothing to drain. The `outbox` option overrides this: `"enabled"` queues events for a sink you will add later, and `"disabled"` turns the queue off.

| Parameter of `POST /drain-outbox` | Effect |
| --- | --- |
| `limit` | Events to handle in this call, from 1 to 1,000 (default 100) |
| `acknowledgeWithoutSink=true` | Without an `outboxEmitter`, marks events as delivered although nothing received them. Use it to clear a queue you do not need |
| `deadLetters=retry` | First queues events again that failed five times and were set aside |
| `deadLetters=discard` | First deletes those events |

## Blob Storage

Without a `blobStore`, every blob is stored in the actor's SQLite database. With one, blobs over `inlineBlobMaxBytes` (256 KiB by default) go to the store:

```ts
import { FsBlobStore } from "@bedstone/rivet/fs-blob-store";

createBedstoneActor({ blobStore: new FsBlobStore("/var/lib/bedstone/blobs") });
```

- `FsBlobStore` keeps files in a directory. Every machine that can run the actor must see the same directory. Files are readable only by the user that runs the actor, and symbolic links inside the directory are refused.
- `MemoryBlobStore` is for tests. It loses everything when the process exits.
- For S3 or another service, implement `BedstoneBlobStore`: `get`, `put`, `head`, and `delete`. Return a `version`, such as an ETag, so the host can skip reading blobs it has already checked.

The host hashes what it reads and refuses altered blobs. Keys include the actor id, so repositories can share a store. **Keep the store configured once it holds blobs**, because the host cannot read them without it.

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `tokenVerifier` | none | Keys for checking tokens. Setting it makes tokens mandatory |
| `requireTokens` | `true` when `tokenVerifier` is set | Overrides whether a token is mandatory |
| `checkpointSigner` | none | `{ signerId, privateKey }`. Signs a checkpoint with each permanent write when the active policy names this signer |
| `blobStore` | none | Storage for large blobs |
| `resourceLimits` | see `BedstoneResourceLimits` | Request, rate, stage, and storage limits |
| `broadcastEvents` | `false` | Send `bedstone:event` |
| `requireRepoKeyBinding` | `false` | Refuse tokens without a `repoKey`. Recommended when several tenants share a deployment |
| `outboxEmitter` | none | Receives events from `POST /drain-outbox` |
| `outbox` | `"enabled"` with an `outboxEmitter`, otherwise `"disabled"` | Whether commits queue events (see [Outbox](#outbox)) |
| `telemetryThreshold` | none | Callback for unusual proposal activity. No request waits for it, and the actor stays awake for it for at most 10 seconds |
| `orphanBlobGraceMs` | 1 hour | How long an unreferenced upload is kept |
| `expectedOrigin` | the repository's allowed origins | Requires one WebAuthn origin |

An unknown or mistyped resource limit throws `ResourceLimitsConfigError` when the actor is defined.

## Behavior Worth Knowing

- **Limits:** refusals are typed as `PayloadTooLarge` (413), `RateLimited` (429), or `CapacityExceeded` (usually 507), apart from protocol errors. As storage passes its thresholds, the host pauses new stages first and then most other writes. A reserve stays available for emergency key revocation. Rate limits are kept in memory and reset when the actor restarts.
- **Busy database:** when too many transactions are waiting, the host answers `CapacityExceeded` with `resource: "database_busy"` (503). Nothing was written, so retry the same request. Emergency key revocation has its own places in that queue and goes first. Under a flood of requests Rivet's own gateway can also shed load with 503 (`x-rivet-error: guard.service_unavailable`) before a request reaches the actor. Retry those too, with backoff, revocations included.
- **Rate limits per token:** maintenance and telemetry calls, forged signatures, and repeated submissions each count against the token that made them. Reads share one limit per repository.
- **Concurrency:** each commit runs in one serialized SQLite transaction. If the log changed while a write waited on the blob store, the host verifies that write again inside the transaction, so a withdrawn approval always blocks the promotion.
- **Cleanup:** expired stages and unreferenced blobs are removed on a schedule through `c.schedule`. Collected stages leave a tombstone and cannot be submitted again.
- **Telemetry:** proposal activity is kept outside signed history. It never appears in bundles, checkpoints, or `explain`, and purging it changes none of them.
- **Search:** uses SQLite FTS5, which the Rivet engine includes. Blobs in an external store are indexed by path and metadata, not by content.

## Links

- Documentation: [https://bedstone.dev](https://bedstone.dev)
- Repository: [IntentionalitySoftware/bedstone](https://github.com/IntentionalitySoftware/bedstone)
- License: MIT
