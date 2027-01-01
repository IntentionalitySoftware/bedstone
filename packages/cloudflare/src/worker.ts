import { detectKeyTypeSupport, PROTOCOL_VERSION, sha256Hex, type BedstoneError, type KeyType } from "@bedstone/core";
import { requireScope, requireUnconfined } from "./access.js";
import { BedstoneDO, type RepositorySummary } from "./bedstone-do.js";
import { errorResponse, invalid, must, notFound, Query, Refusal, refuse, unexpected, valueResponse } from "./http.js";
import { checkDeclaredSize } from "./ingress.js";
import { HostConfigError, rateLimited, resolveLimits } from "./resources.js";
import { bearerToken, isRepoId, isRepoKey, unauthorized, verifyToken, type TokenClaims } from "./tokens.js";
import {
  ADDRESS_HEADER,
  describeHost,
  EDGE_KEY_HEADER,
  EDGE_LOOKUP_HEADER,
  EDGE_SIZE_HEADER,
  edgeCacheUrl,
  INTERNAL_HEADERS,
  SUMMARY_HEADER,
  tokenKeysOf,
  type BedstoneEnv,
} from "./types.js";

export { BedstoneDO };

/** How long the edge cache may keep a copy of a blob. Erasure reaches only the copies of one data center. */
const EDGE_CACHE_SECONDS = 86_400;

let keyTypes: Promise<Readonly<Record<KeyType, boolean>>> | undefined;
const supportedKeyTypes = (): NonNullable<typeof keyTypes> => (keyTypes ??= detectKeyTypeSupport());

async function authenticate(request: Request, env: BedstoneEnv): Promise<TokenClaims> {
  const token = bearerToken(request) ?? refuse(unauthorized("The request needs an access token"));
  return must(await verifyToken(token, tokenKeysOf(env), Date.now()));
}

async function getHealth(url: URL): Promise<Response> {
  new Query(url, []);
  const supported = await supportedKeyTypes();
  const body = { status: "ok", protocolVersion: PROTOCOL_VERSION, crypto: { keyTypes: supported } };
  if (Object.values(supported).some(Boolean)) return valueResponse(body);
  return errorResponse({
    code: "UnsupportedAlgorithm",
    message: "This runtime cannot verify any signature",
    keyType: "ml-dsa-65",
    operation: "verify",
  });
}

/** A token is for one repository, so the caller may read at most one. */
async function getRepos(request: Request, env: BedstoneEnv, url: URL): Promise<Response> {
  const claims = await authenticate(request, env);
  requireScope(claims, "read");
  requireUnconfined(claims);
  const query = new Query(url, ["afterRepoId", "limit"]);
  const after = query.text("afterRepoId");
  if (after !== undefined && !isRepoId(after)) refuse(invalid("afterRepoId is a repository ID", "afterRepoId"));
  query.integer("limit", 1, 1_000);
  const asked = new Request(url.origin, { headers: request.headers });
  asked.headers.set(SUMMARY_HEADER, "1");
  const response = await openRepository(env, claims).fetch(asked);
  const answer = (await response.json()) as
    | { readonly ok: true; readonly value: RepositorySummary | null }
    | { readonly ok: false; readonly error: BedstoneError };
  const held = answer.ok ? answer.value : null;
  return valueResponse({ repos: held && (after === undefined || held.repoId > after) ? [held] : [] });
}

/**
 * What the host can do, with the usage of the repository that the token is for. Until that exists, nothing is used.
 */
async function getResources(request: Request, env: BedstoneEnv, url: URL): Promise<Response> {
  const claims = await authenticate(request, env);
  requireScope(claims, "read");
  new Query(url, []);
  const held = await openRepository(env, claims).fetch(new Request(`${url.origin}/resources`, { headers: internalHeaders(request) }));
  if (held.status !== 404) return held;
  await held.body?.cancel();
  const usage = { storageBytes: 0, openStages: 0, pendingOutboxEvents: 0, capacityBand: "normal" };
  return valueResponse({ ...describeHost(env, await supportedKeyTypes(), resolveLimits(env.BEDSTONE_RESOURCE_LIMITS)), usage });
}

/** The headers of a request, without those that only the host itself may set. */
function internalHeaders(request: Request): Headers {
  const headers = new Headers(request.headers);
  for (const name of INTERNAL_HEADERS) headers.delete(name);
  return headers;
}

const homeOf = ({ repoKey, repoId }: TokenClaims): string => repoKey ?? repoId!;

/**
 * Opens the Durable Object that a token names, and never one that only the path names: opening it creates its database.
 * The object named by a repository ID passes requests on to the alias that holds the repository.
 */
function openRepository(env: BedstoneEnv, claims: TokenClaims): DurableObjectStub {
  return env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(homeOf(claims)));
}

/**
 * Serves large blobs from the cache of this data center. The Durable Object authorizes each request and resolves it to
 * a blob before the cache is asked, and whatever it answers other than the place of a large blob is passed on.
 */
async function fetchThroughCache(
  request: Request,
  stub: DurableObjectStub,
  env: BedstoneEnv,
  ctx: ExecutionContext,
): Promise<Response> {
  const lookup = new Request(request);
  lookup.headers.set(EDGE_LOOKUP_HEADER, "1");
  const authorized = await stub.fetch(lookup);
  const [key, size] = [authorized.headers.get(EDGE_KEY_HEADER), authorized.headers.get(EDGE_SIZE_HEADER)];
  if (key === null || size === null) return authorized;
  const headers = new Headers(authorized.headers);
  for (const name of [EDGE_KEY_HEADER, EDGE_SIZE_HEADER, "content-length"]) headers.delete(name);
  if (authorized.status !== 200) return new Response(null, { status: authorized.status, headers });

  const cacheKey = edgeCacheUrl(key);
  const hit = await caches.default.match(cacheKey).catch(() => undefined);
  if (hit?.status === 200 && hit.headers.get("content-length") === size) return new Response(hit.body, { headers });

  const object = await env.BEDSTONE_BLOBS.get(key).catch(() => null);
  const bytes = object && String(object.size) === size ? new Uint8Array(await object.arrayBuffer()) : undefined;
  if (!bytes || !key.endsWith(await sha256Hex(bytes))) return stub.fetch(request);
  // The cache does not take a private response. This one is stored under a name that no client can request.
  const stored = new Response(bytes, { headers: { "cache-control": `public, max-age=${EDGE_CACHE_SECONDS}` } });
  const keep = async (): Promise<void> => {
    await caches.default.put(cacheKey, stored);
    // An erasure that ran since the blob was authorized did not see this copy.
    const again = await stub.fetch(new Request(lookup));
    await again.body?.cancel();
    if (again.status === 410) await caches.default.delete(cacheKey);
  };
  ctx.waitUntil(keep().catch(() => {}));
  return new Response(bytes, { headers });
}

/**
 * Whether a token can be for a repository, as far as the names tell. Two aliases or two IDs have to be equal. Whether an
 * alias and an ID name the same repository is for the Durable Object to say.
 */
function mayBeFor({ repoKey, repoId }: TokenClaims, repo: string): boolean {
  return [repoKey, repoId].every((name) => name === undefined || isRepoId(name) !== isRepoId(repo) || name === repo);
}

async function handle(request: Request, env: BedstoneEnv, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const isGet = request.method === "GET";
  if (isGet && url.pathname === "/health") return getHealth(url);
  const limits = resolveLimits(env.BEDSTONE_RESOURCE_LIMITS);
  if (isGet && url.pathname === "/repos") return getRepos(request, env, url);
  if (isGet && url.pathname === "/resources") return getResources(request, env, url);

  const [, encoded, route] = /^\/repos\/([^/]+)(\/.*)$/.exec(url.pathname) ?? [];
  let repo: string | undefined;
  try {
    repo = encoded && decodeURIComponent(encoded);
  } catch {
    refuse(invalid("The path is not valid percent-encoding"));
  }
  if (!isRepoKey(repo) || route === undefined) return refuse(notFound("The host has no such route"));

  if (isGet && route === "/health") return getHealth(url);

  const claims = await authenticate(request, env);
  if (!mayBeFor(claims, repo)) {
    refuse(unauthorized("The request needs an access token for this repository"));
  }
  const isSubmission = request.method === "POST" && route === "/artifacts";
  if (env.BEDSTONE_RATE_LIMITER && !isSubmission) {
    const { success } = await env.BEDSTONE_RATE_LIMITER.limit({ key: homeOf(claims) });
    if (!success) refuse(rateLimited("Requests for this repository are over their rate limit", 1_000));
  }
  const maxBytes = request.method === "PUT" ? limits.maxBlobRequestBytes : limits.maxJsonRequestBytes;
  const tooLarge = checkDeclaredSize(request, maxBytes);
  if (tooLarge) refuse(tooLarge);

  url.pathname = route;
  const forwarded = new Request(new Request(url, request), { headers: internalHeaders(request) });
  forwarded.headers.set(ADDRESS_HEADER, repo);
  const stub = openRepository(env, claims);
  const mayBeCached = isGet && env.BEDSTONE_EDGE_BLOB_CACHE === "true" && /^\/(?:blobs|files)\//.test(route);
  return mayBeCached ? fetchThroughCache(forwarded, stub, env, ctx) : stub.fetch(forwarded);
}

/** The HTTP host of §21: many repositories, each under `/repos/{repo}/`. */
const worker = {
  async fetch(request: Request, env: BedstoneEnv, ctx: ExecutionContext): Promise<Response> {
    try {
      return await handle(request, env, ctx);
    } catch (cause) {
      if (cause instanceof Refusal) return errorResponse(cause.error);
      if (cause instanceof HostConfigError) {
        console.error(cause.message);
        return errorResponse({ code: "CorruptProjection", message: "The host is misconfigured and refuses to run" });
      }
      console.error(cause);
      // The platform says so when a Durable Object moved or has too much to do, and the same request may work next time.
      const { retryable, overloaded } = Object(cause) as { readonly retryable?: boolean; readonly overloaded?: boolean };
      if (retryable || overloaded) return errorResponse(rateLimited("The repository is not available at the moment", 1_000));
      return errorResponse(unexpected());
    }
  },
};
export default worker;
