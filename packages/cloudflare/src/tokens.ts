import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeJcs,
  err,
  isRefName,
  isTreePath,
  ok,
  utf8Decode,
  utf8Encode,
  verifySignature,
  type ArtifactKind,
  type BedstoneError,
  type Result,
} from "@bedstone/core";
import { HostConfigError } from "./resources.js";

export const SCOPES = ["read", "stage", "approve", "record", "promote", "telemetry", "admin"] as const;
export type Scope = (typeof SCOPES)[number];

/** What an access token says (§21.8). At least one of `repoId` and `repoKey` is present. */
export interface TokenClaims {
  readonly repoId?: string;
  /** The name the repository is stored under: its alias, or its repository ID. */
  readonly repoKey?: string;
  readonly subject: string;
  readonly scopes: readonly Scope[];
  readonly refs?: readonly string[];
  readonly pathPrefixes?: readonly string[];
  readonly issuedAt: number;
  readonly expiresAt: number;
}

/** The keys that tokens are checked against. */
export interface TokenKeys {
  /** The shared secret of `hs256` tokens, at least 32 bytes. */
  readonly hmacSecret?: string;
  /** The public key of `ed25519` tokens, as 32 bytes in base64url. */
  readonly ed25519PublicKey?: string;
}

export const MAX_TOKEN_TTL_MS = 31_536_000_000;
export const DEFAULT_TOKEN_TTL_MS = 3_600_000;

const PREFIX = "bst3";
const MAX_TOKEN_CHARS = 65_536;
const REPO_ID = /^bedstone:[0-9a-f]{64}$/;
const ALIAS = /^[a-z0-9][a-z0-9-]{0,62}$/;
const MAX_PREFIX_CHARS = 4_096;

export function isRepoId(name: string): boolean {
  return REPO_ID.test(name);
}

/** A repository ID or an alias: what may stand in `/repos/{repo}/` (§21.9). */
export function isRepoKey(name: unknown): name is string {
  return typeof name === "string" && (REPO_ID.test(name) || ALIAS.test(name));
}

function distinct(value: unknown, isMember: (item: unknown) => boolean): boolean {
  return Array.isArray(value) && value.length > 0 && value.every(isMember) && new Set(value).size === value.length;
}

const isTime = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

const CLAIM_CHECKS: Readonly<Record<keyof TokenClaims, (value: unknown) => boolean>> = {
  repoId: (value) => typeof value === "string" && REPO_ID.test(value),
  repoKey: isRepoKey,
  subject: (value) => typeof value === "string" && value.length >= 1 && value.length <= 256,
  scopes: (value) => distinct(value, (scope) => SCOPES.includes(scope as Scope)),
  refs: (value) => distinct(value, isRefName),
  pathPrefixes: (value) =>
    distinct(value, (prefix) => isTreePath(prefix) && (prefix as string).length <= MAX_PREFIX_CHARS),
  issuedAt: isTime,
  expiresAt: isTime,
};
const OPTIONAL_CLAIMS: readonly string[] = ["repoId", "repoKey", "refs", "pathPrefixes"];

/** Names the first claim that is malformed, missing, or unknown. */
export function malformedClaim(claims: Readonly<Record<string, unknown>>): string | undefined {
  const unknown = Object.keys(claims).find((name) => !Object.hasOwn(CLAIM_CHECKS, name));
  if (unknown !== undefined) return unknown;
  for (const [name, isValid] of Object.entries(CLAIM_CHECKS)) {
    const value = claims[name];
    if (value === undefined ? !OPTIONAL_CLAIMS.includes(name) : !isValid(value)) return name;
  }
  return claims["repoId"] === undefined && claims["repoKey"] === undefined ? "repoId" : undefined;
}

function hmacKey(secret: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  const bytes = utf8Encode(secret);
  if (bytes.length < 32) throw new HostConfigError("The HMAC secret for access tokens must be at least 32 bytes");
  return crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}

function encodeClaims(claims: TokenClaims): string {
  const malformed = malformedClaim(claims as unknown as Record<string, unknown>);
  const text = canonicalizeJcs(claims);
  if (malformed !== undefined || !text.ok) throw new TypeError(`The token claim ${malformed ?? "set"} is malformed`);
  return bytesToBase64Url(utf8Encode(text.value));
}

/** Issues a token signed with the shared secret. */
export async function issueTokenHs256(claims: TokenClaims, secret: string): Promise<string> {
  const message = `${PREFIX}.hs256.${encodeClaims(claims)}`;
  const signature = await crypto.subtle.sign("HMAC", await hmacKey(secret, "sign"), utf8Encode(message));
  return `${message}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

/** Issues a token signed with an Ed25519 private key, which the host never needs to hold. */
export async function issueTokenEd25519(claims: TokenClaims, privateKey: CryptoKey): Promise<string> {
  const message = `${PREFIX}.ed25519.${encodeClaims(claims)}`;
  const signature = await crypto.subtle.sign("Ed25519", privateKey, utf8Encode(message));
  return `${message}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

export const unauthorized = (message: string): BedstoneError => ({ code: "Unauthorized", message });
export const forbidden = (message: string): BedstoneError => ({ code: "Forbidden", message });

async function isSigned(algorithm: string, message: string, signature: string, keys: TokenKeys): Promise<boolean> {
  const { hmacSecret, ed25519PublicKey } = keys;
  if (algorithm === "hs256" && hmacSecret) {
    const bytes = base64UrlToBytes(signature);
    return bytes.ok && crypto.subtle.verify("HMAC", await hmacKey(hmacSecret, "verify"), bytes.value, utf8Encode(message));
  }
  if (algorithm === "ed25519" && ed25519PublicKey) {
    const verified = await verifySignature({
      keyType: "ed25519",
      publicKey: ed25519PublicKey,
      signature,
      message: utf8Encode(message),
    });
    return verified.ok && verified.value;
  }
  return false;
}

/** Checks the signature, the form, and the time window of a token. What it is for is left to the caller. */
export async function verifyToken(token: string, keys: TokenKeys, nowMs: number): Promise<Result<TokenClaims>> {
  const refused = err(unauthorized("The access token is malformed, expired, or not valid here"));
  const [prefix, algorithm, payload, signature, ...rest] = token.length <= MAX_TOKEN_CHARS ? token.split(".") : [];
  if (prefix !== PREFIX || !algorithm || !payload || !signature || rest.length > 0) return refused;
  if (!(await isSigned(algorithm, `${prefix}.${algorithm}.${payload}`, signature, keys))) return refused;
  const bytes = base64UrlToBytes(payload);
  const text = bytes.ok ? utf8Decode(bytes.value) : bytes;
  if (!text.ok) return refused;
  let claims: unknown;
  try {
    claims = JSON.parse(text.value);
  } catch {
    return refused;
  }
  if (typeof claims !== "object" || claims === null || Array.isArray(claims)) return refused;
  if (malformedClaim(claims as Record<string, unknown>) !== undefined) return refused;
  const { issuedAt, expiresAt } = claims as TokenClaims;
  return issuedAt <= nowMs && nowMs < expiresAt ? ok(claims as TokenClaims) : refused;
}

/** The token of an `Authorization: Bearer` header. */
export function bearerToken(request: Request): string | undefined {
  return /^Bearer +([^\s]+)$/i.exec(request.headers.get("authorization") ?? "")?.[1];
}

/** The scope that submitting an artifact of a kind needs (§21.8). */
export function scopeFor(kind: ArtifactKind): Scope {
  switch (kind) {
    case "stage":
      return "stage";
    case "approval":
      return "approve";
    case "record":
      return "record";
    default:
      return "promote";
  }
}

export function isConfined({ refs, pathPrefixes }: TokenClaims): boolean {
  return refs !== undefined || pathPrefixes !== undefined;
}
