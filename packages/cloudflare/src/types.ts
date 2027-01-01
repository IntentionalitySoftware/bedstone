import { PROTOCOL_VERSION, type KeyType } from "@bedstone/core";
import type { OutboxEvent } from "./outbox.js";
import type { ResourceLimits } from "./resources.js";
import type { TokenKeys } from "./tokens.js";

/** The bindings and variables of the Worker and the Durable Object. */
export interface BedstoneEnv {
  readonly BEDSTONE_DO: DurableObjectNamespace;
  readonly BEDSTONE_BLOBS: R2Bucket;
  /** Receives one message for each accepted artifact. Optional. */
  readonly BEDSTONE_EVENTS?: Queue<OutboxEvent>;
  /**
   * Limits requests for each repository before its Durable Object is opened. Optional. It never applies to
   * `POST /artifacts`, because a rate may not block a revocation (§21.6).
   */
  readonly BEDSTONE_RATE_LIMITER?: RateLimit;
  /** The secret of `hs256` access tokens, at least 32 bytes. With it, the host also serves `POST /tokens`. */
  readonly BEDSTONE_TOKEN_HMAC_SECRET?: string;
  /** The public key of `ed25519` access tokens, in base64url. */
  readonly BEDSTONE_TOKEN_ED25519_PUBLIC_KEY?: string;
  /** A JSON object with configuration keys of §21.6. */
  readonly BEDSTONE_RESOURCE_LIMITS?: string;
  /** A JSON array of `{ keyId, type, privateKey, companionPrivateKey? }`, with PKCS #8 keys in base64url. */
  readonly BEDSTONE_CHECKPOINT_KEYS?: string;
  /** `"true"` keeps large blobs in the cache of the data center. Off by default. */
  readonly BEDSTONE_EDGE_BLOB_CACHE?: string;
}

export function tokenKeysOf(env: BedstoneEnv): TokenKeys {
  return {
    ...(env.BEDSTONE_TOKEN_HMAC_SECRET ? { hmacSecret: env.BEDSTONE_TOKEN_HMAC_SECRET } : {}),
    ...(env.BEDSTONE_TOKEN_ED25519_PUBLIC_KEY ? { ed25519PublicKey: env.BEDSTONE_TOKEN_ED25519_PUBLIC_KEY } : {}),
  };
}

/** What a host can do and how much it takes (§21.1). */
export function describeHost(
  env: BedstoneEnv,
  keyTypes: Readonly<Record<KeyType, boolean>>,
  budgets: ResourceLimits,
): object {
  return {
    protocolVersion: PROTOCOL_VERSION,
    crypto: { keyTypes },
    capabilities: {
      search: true,
      tokens: Boolean(env.BEDSTONE_TOKEN_HMAC_SECRET),
      multiRepo: true,
      edgeBlobCache: env.BEDSTONE_EDGE_BLOB_CACHE === "true",
    },
    budgets,
  };
}

/** Set by the Worker to ask for the line of a repository in `GET /repos`. */
export const SUMMARY_HEADER = "x-bedstone-summary";
/** Set by the Worker to the name in the path, which may be another name of the repository than the one that opened it. */
export const ADDRESS_HEADER = "x-bedstone-address";
/** Between Durable Objects: asks the one named by a repository ID to record that an alias holds the repository. */
export const CLAIM_HEADER = "x-bedstone-claim";
/** Between Durable Objects: asks the one named by an alias whether it holds the repository with this ID. */
export const HOLDS_HEADER = "x-bedstone-holds";
/** Set by the Worker, and removed from client requests, to ask the Durable Object for the place of a blob. */
export const EDGE_LOOKUP_HEADER = "x-bedstone-edge-lookup";
export const EDGE_KEY_HEADER = "x-bedstone-edge-key";
export const EDGE_SIZE_HEADER = "x-bedstone-edge-size";
/** What a client may not say. The Worker removes these headers from every request. */
export const INTERNAL_HEADERS = [SUMMARY_HEADER, ADDRESS_HEADER, CLAIM_HEADER, HOLDS_HEADER, EDGE_LOOKUP_HEADER] as const;

/** The name of a blob in the edge cache. No client can request it. */
export const edgeCacheUrl = (key: string): string => `https://bedstone-edge-cache.invalid/${key}`;
