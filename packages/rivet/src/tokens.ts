import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeJcs,
  ok,
  parseStrictJson,
  utf8Decode,
  utf8Encode,
  type Result,
} from "@bedstone/core";
import { checkShape, distinct, integer, oneOf, pathPrefix, refName, repoId, text, type Shape } from "./check.js";
import { invalidRequest } from "./errors.js";

export const TOKEN_SCOPES = ["read", "stage", "approve", "record", "promote", "telemetry", "admin"] as const;
export type TokenScope = (typeof TOKEN_SCOPES)[number];

/** What a token says, on every host (§21.8). */
export interface TokenClaims {
  readonly repoId?: string;
  /** The actor key. Needed for a token that is issued before the repository's inception. */
  readonly repoKey?: string;
  /** Who holds the token, for logs. It grants nothing. */
  readonly subject: string;
  readonly scopes: readonly TokenScope[];
  readonly refs?: readonly string[];
  readonly pathPrefixes?: readonly string[];
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export interface TokenKeys {
  /** At least 32 bytes. With several, the first signs new tokens and every one verifies, so that a secret can be rotated. */
  readonly hmacSecret?: string | readonly string[];
  /** Ed25519 public keys in base64url. Tokens signed with the private keys are accepted, which never have to be on the host. */
  readonly ed25519PublicKeys?: readonly string[];
}

/** One of the two: a secret that the host may hold too, or an Ed25519 private key that it does not. */
export type TokenSigningKey = { readonly hmacSecret: string } | { readonly ed25519PrivateKey: CryptoKey };

export type CreateTokenInput = Omit<TokenClaims, "issuedAt" | "expiresAt"> & {
  /** From 1 to 31,536,000,000. Default: one hour. */
  readonly ttlMs?: number;
  /** Default: now. */
  readonly issuedAt?: number;
};

const PREFIX = "bst2";
const MIN_SECRET_BYTES = 32;
const MAX_TOKEN_LENGTH = 65_536;
export const DEFAULT_TTL_MS = 3_600_000;
const MAX_TTL_MS = 31_536_000_000;
const HMAC_BYTES = 32;
const HMAC = { name: "HMAC", hash: "SHA-256" } as const;

const grants: Shape = {
  required: { subject: text(1, 256), scopes: distinct(oneOf(TOKEN_SCOPES)) },
  optional: { refs: distinct(refName), pathPrefixes: distinct(pathPrefix) },
};
const claimsShape: Shape = {
  required: { ...grants.required, issuedAt: integer(), expiresAt: integer() },
  optional: { ...grants.optional, repoId, repoKey: text(1, 1024) },
};

/** What `POST /tokens` takes. Admin tokens come from the operator only, so that a leaked one cannot renew itself. */
export const tokenRequestShape: Shape = {
  required: { ...grants.required, scopes: distinct(oneOf(TOKEN_SCOPES.filter((scope) => scope !== "admin"))) },
  optional: { ...grants.optional, ttlMs: integer(1, MAX_TTL_MS) },
};

/** Copies bytes into a buffer of their own, which is what WebCrypto's types ask for. */
const own = (bytes: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(bytes);

function importSecret(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", own(utf8Encode(secret)), HMAC, false, ["sign", "verify"]);
}

/** Issues an access token for one repository. */
export async function createToken(input: CreateTokenInput, key: TokenSigningKey): Promise<Result<string>> {
  const { ttlMs = DEFAULT_TTL_MS, issuedAt = Date.now(), ...rest } = input;
  if (!integer(1, MAX_TTL_MS)(ttlMs)) return invalidRequest("ttlMs is an integer from 1 to 31,536,000,000", "ttlMs");
  const claims: TokenClaims = { ...rest, issuedAt, expiresAt: issuedAt + ttlMs };
  const malformed = checkShape(claims, claimsShape);
  if (malformed) return malformed;
  if (claims.repoId === undefined && claims.repoKey === undefined) {
    return invalidRequest("A token names its repository with repoId, repoKey, or both", "repoId");
  }
  if ("hmacSecret" in key && utf8Encode(key.hmacSecret).length < MIN_SECRET_BYTES) {
    return invalidRequest("hmacSecret has at least 32 bytes", "hmacSecret");
  }
  const payload = canonicalizeJcs(claims);
  if (!payload.ok) return payload;
  const signed = `${PREFIX}.${bytesToBase64Url(utf8Encode(payload.value))}`;
  const signature =
    "hmacSecret" in key
      ? await crypto.subtle.sign("HMAC", await importSecret(key.hmacSecret), own(utf8Encode(signed)))
      : await crypto.subtle.sign("Ed25519", key.ed25519PrivateKey, own(utf8Encode(signed)));
  return ok(`${signed}.${bytesToBase64Url(new Uint8Array(signature))}`);
}

export interface VerifiedToken {
  readonly claims: TokenClaims;
  /** Identifies the token. Encoding its signature in another way does not change it. */
  readonly id: string;
}

/** Checks tokens against the keys of the operator. Any failure is `undefined`: the caller learns nothing more. */
export class TokenVerifier {
  private readonly secrets: readonly string[];
  private readonly publicKeys: readonly string[];
  private imported: Promise<{ readonly hmac: readonly CryptoKey[]; readonly ed25519: readonly CryptoKey[] }> | undefined;

  constructor(keys: TokenKeys) {
    const { hmacSecret = [], ed25519PublicKeys = [] } = keys;
    this.secrets = typeof hmacSecret === "string" ? [hmacSecret] : hmacSecret;
    this.publicKeys = ed25519PublicKeys;
    if (this.secrets.length + this.publicKeys.length === 0) {
      throw new Error("Bedstone needs tokens.hmacSecret or tokens.ed25519PublicKeys to authenticate callers");
    }
    if (this.secrets.some((secret) => utf8Encode(secret).length < MIN_SECRET_BYTES)) {
      throw new Error("tokens.hmacSecret has at least 32 bytes");
    }
    for (const key of this.publicKeys) {
      const bytes = base64UrlToBytes(key);
      if (!bytes.ok || bytes.value.length !== 32) throw new Error("tokens.ed25519PublicKeys holds 32-byte keys in base64url");
    }
  }

  /** What the host signs its own tokens with, if it can (`POST /tokens`). */
  get signingKey(): TokenSigningKey | undefined {
    const [hmacSecret] = this.secrets;
    return hmacSecret === undefined ? undefined : { hmacSecret };
  }

  private async importKeys() {
    return {
      hmac: await Promise.all(this.secrets.map(importSecret)),
      ed25519: await Promise.all(
        this.publicKeys.map((key) => {
          const bytes = base64UrlToBytes(key);
          return crypto.subtle.importKey("raw", own(bytes.ok ? bytes.value : new Uint8Array()), "Ed25519", false, ["verify"]);
        }),
      ),
    };
  }

  async verify(token: string, nowMs: number): Promise<VerifiedToken | undefined> {
    if (token.length > MAX_TOKEN_LENGTH) return undefined;
    const [prefix, payload, sig, ...rest] = token.split(".");
    if (prefix !== PREFIX || !payload || !sig || rest.length > 0) return undefined;
    const signature = base64UrlToBytes(sig);
    if (!signature.ok) return undefined;
    const signed = own(utf8Encode(`${PREFIX}.${payload}`));
    const keys = await (this.imported ??= this.importKeys());
    const [algorithm, candidates] =
      signature.value.length === HMAC_BYTES ? (["HMAC", keys.hmac] as const) : (["Ed25519", keys.ed25519] as const);
    const checks = await Promise.all(
      candidates.map((key) => crypto.subtle.verify(algorithm, key, own(signature.value), signed).catch(() => false)),
    );
    if (!checks.includes(true)) return undefined;

    const bytes = base64UrlToBytes(payload);
    const json = bytes.ok ? utf8Decode(bytes.value) : bytes;
    const value = json.ok ? parseStrictJson(json.value) : json;
    if (!value.ok || checkShape(value.value, claimsShape)) return undefined;
    const claims = value.value as unknown as TokenClaims;
    if (claims.repoId === undefined && claims.repoKey === undefined) return undefined;
    return claims.issuedAt <= nowMs && nowMs < claims.expiresAt ? { claims, id: payload } : undefined;
  }
}
