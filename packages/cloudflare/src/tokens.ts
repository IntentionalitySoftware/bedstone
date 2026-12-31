import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeJcs,
  constantTimeEqualString,
  err,
  importEd25519PublicKeyBase64Url,
  ok,
  parseBedstoneId,
  sha256Hex,
  utf8Decode,
  utf8Encode,
  type ArtifactKind,
  type BedstoneError,
  type Result,
} from "@bedstone/core";
import {
  CAPABILITY_SCOPES,
  type BedstoneEnv,
  type CapabilityScope,
  type CapabilityTokenAlgorithm,
  type CapabilityTokenPayload,
  type CapabilityTokenVerifierConfig,
} from "./types.js";

export const CAPABILITY_TOKEN_VERSION = "bst1" as const;

const VALID_SCOPES = new Set<string>(CAPABILITY_SCOPES);
const PAYLOAD_ALLOWED_KEYS = new Set([
  "bedstoneId",
  "scopes",
  "keyId",
  "expiresAt",
  "issuedAt",
  "repoKey",
]);
const MAX_REPO_KEY_CHARS = 1_024;

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export interface IssueCapabilityTokenInput {
  readonly bedstoneId: string;
  readonly scopes: readonly CapabilityScope[];
  readonly keyId: string;
  /** Limits the token to the repository stored under this key, even before that repository has an inception. */
  readonly repoKey?: string;
  /** Lifetime in milliseconds (> 0; no 60s minimum floor). Mutually exclusive with expiresAt. */
  readonly ttlMs?: number;
  /** Explicit epoch ms expiration timestamp. */
  readonly expiresAt?: number;
  /** Reference current timestamp in epoch ms (defaults to Date.now()). */
  readonly nowMs?: number;
}

export interface VerifyCapabilityTokenRequirements {
  readonly expectedBedstoneId?: string;
  /** The key this repository is stored under, or a check for it. A token whose `repoKey` names another one is refused. */
  readonly expectedRepoKey?: string | ((repoKey: string) => boolean);
  /** Refuses a token that has no `repoKey` (default: false). */
  readonly requireRepoKey?: boolean;
  /** Single required scope or any-of scopes (at least one must be granted). */
  readonly requiredScope?: CapabilityScope | readonly CapabilityScope[];
  /** Reference current timestamp in epoch ms (defaults to Date.now()). */
  readonly nowMs?: number;
}

export function requiredScopeForArtifactKind(
  kind: ArtifactKind,
): CapabilityScope {
  switch (kind) {
    case "stage":
      return "stage";
    case "ticket_delta":
    case "note":
    case "alert":
    case "approval":
      return "append";
    case "inception":
    case "policy":
    case "commit":
    case "promote":
      return "promote";
  }
}

function validateTokenPayload(
  raw: unknown,
): Result<CapabilityTokenPayload, BedstoneError> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return err({
      code: "InvalidManifest",
      message: "Capability token payload must be a JSON object",
      path: "capability_token",
    });
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!PAYLOAD_ALLOWED_KEYS.has(key)) {
      return err({
        code: "InvalidManifest",
        message: `Unknown field "${key}" in capability token payload`,
        path: `capability_token.${key}`,
      });
    }
  }

  const bedstoneId = obj["bedstoneId"];
  if (typeof bedstoneId !== "string" || parseBedstoneId(bedstoneId) === null) {
    return err({
      code: "InvalidManifest",
      message: 'Capability token bedstoneId must be a valid "bedstone:<64-hex>" repository ID',
      path: "capability_token.bedstoneId",
    });
  }

  const keyId = obj["keyId"];
  if (typeof keyId !== "string" || keyId.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Capability token keyId must be a non-empty string",
      path: "capability_token.keyId",
    });
  }

  const scopesRaw = obj["scopes"];
  if (!Array.isArray(scopesRaw) || scopesRaw.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Capability token scopes must be a non-empty array",
      path: "capability_token.scopes",
    });
  }
  const dedupedScopes: CapabilityScope[] = [];
  const seen = new Set<string>();
  for (const s of scopesRaw) {
    if (typeof s !== "string" || !VALID_SCOPES.has(s)) {
      return err({
        code: "InvalidManifest",
        message: `Invalid capability scope "${String(s)}"`,
        path: "capability_token.scopes",
      });
    }
    if (!seen.has(s)) {
      seen.add(s);
      dedupedScopes.push(s as CapabilityScope);
    }
  }

  const expiresAt = obj["expiresAt"];
  if (
    typeof expiresAt !== "number" ||
    !Number.isFinite(expiresAt) ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= 0
  ) {
    return err({
      code: "InvalidManifest",
      message: "Capability token expiresAt must be a positive safe integer epoch ms",
      path: "capability_token.expiresAt",
    });
  }

  const issuedAt = obj["issuedAt"];
  if (issuedAt !== undefined) {
    if (
      typeof issuedAt !== "number" ||
      !Number.isFinite(issuedAt) ||
      !Number.isSafeInteger(issuedAt) ||
      issuedAt < 0 ||
      issuedAt > expiresAt
    ) {
      return err({
        code: "InvalidManifest",
        message: "Capability token issuedAt must be a non-negative safe integer <= expiresAt",
        path: "capability_token.issuedAt",
      });
    }
  }

  const repoKey = obj["repoKey"];
  if (
    repoKey !== undefined &&
    (typeof repoKey !== "string" ||
      repoKey.length === 0 ||
      repoKey.length > MAX_REPO_KEY_CHARS)
  ) {
    return err({
      code: "InvalidManifest",
      message: `Capability token repoKey must be a string of 1 to ${MAX_REPO_KEY_CHARS} characters`,
      path: "capability_token.repoKey",
    });
  }

  return ok({
    bedstoneId,
    scopes: dedupedScopes,
    keyId,
    expiresAt,
    ...(issuedAt !== undefined ? { issuedAt } : {}),
    ...(repoKey !== undefined ? { repoKey } : {}),
  });
}

function buildPayloadFromInput(
  input: IssueCapabilityTokenInput,
): Result<CapabilityTokenPayload, BedstoneError> {
  const now = input.nowMs ?? Date.now();
  let expiresAt: number;
  if (input.expiresAt !== undefined) {
    expiresAt = input.expiresAt;
  } else if (input.ttlMs !== undefined) {
    if (
      typeof input.ttlMs !== "number" ||
      !Number.isFinite(input.ttlMs) ||
      input.ttlMs <= 0
    ) {
      return err({
        code: "InvalidManifest",
        message: "Capability token ttlMs must be a positive finite number",
        path: "capability_token.ttlMs",
      });
    }
    expiresAt = Math.trunc(now + input.ttlMs);
  } else {
    return err({
      code: "InvalidManifest",
      message: "Capability token requires either ttlMs or expiresAt",
      path: "capability_token.expiresAt",
    });
  }

  return validateTokenPayload({
    bedstoneId: input.bedstoneId,
    scopes: input.scopes,
    keyId: input.keyId,
    expiresAt,
    issuedAt: Math.trunc(now),
    ...(input.repoKey !== undefined ? { repoKey: input.repoKey } : {}),
  });
}

async function importHmacKey(
  secret: string | Uint8Array,
  usage: "sign" | "verify",
): Promise<Result<CryptoKey, BedstoneError>> {
  const raw = typeof secret === "string" ? utf8Encode(secret) : secret;
  if (raw.byteLength === 0) {
    return err({
      code: "InvalidManifest",
      message: "HMAC capability token secret must not be empty",
      path: "capability_token.hmacSecret",
    });
  }
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      toArrayBuffer(raw),
      { name: "HMAC", hash: "SHA-256" },
      false,
      [usage],
    );
    return ok(key);
  } catch (e) {
    return err({
      code: "InvalidManifest",
      message: `Failed to import HMAC key: ${String(e)}`,
      path: "capability_token.hmacSecret",
    });
  }
}

/**
 * Issues a short-lived HMAC-SHA256 scoped capability token (no 60s minimum floor).
 */
export async function issueCapabilityTokenHs256(
  input: IssueCapabilityTokenInput,
  secret: string | Uint8Array,
): Promise<Result<string, BedstoneError>> {
  const payloadRes = buildPayloadFromInput(input);
  if (!payloadRes.ok) return payloadRes;

  const jcsRes = canonicalizeJcs(payloadRes.value);
  if (!jcsRes.ok) return jcsRes;

  const payloadB64u = bytesToBase64Url(utf8Encode(jcsRes.value));
  const signingInput = `${CAPABILITY_TOKEN_VERSION}.hs256.${payloadB64u}`;

  const keyRes = await importHmacKey(secret, "sign");
  if (!keyRes.ok) return keyRes;

  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    keyRes.value,
    toArrayBuffer(utf8Encode(signingInput)),
  );
  const sigB64u = bytesToBase64Url(new Uint8Array(sigBuf));
  return ok(`${signingInput}.${sigB64u}`);
}

/**
 * Issues a short-lived Ed25519 scoped capability token (no 60s minimum floor).
 */
export async function issueCapabilityTokenEd25519(
  input: IssueCapabilityTokenInput,
  privateKey: CryptoKey,
): Promise<Result<string, BedstoneError>> {
  const payloadRes = buildPayloadFromInput(input);
  if (!payloadRes.ok) return payloadRes;

  const jcsRes = canonicalizeJcs(payloadRes.value);
  if (!jcsRes.ok) return jcsRes;

  const payloadB64u = bytesToBase64Url(utf8Encode(jcsRes.value));
  const signingInput = `${CAPABILITY_TOKEN_VERSION}.ed25519.${payloadB64u}`;

  try {
    const sigBuf = await crypto.subtle.sign(
      "Ed25519",
      privateKey,
      toArrayBuffer(utf8Encode(signingInput)),
    );
    const sigB64u = bytesToBase64Url(new Uint8Array(sigBuf));
    return ok(`${signingInput}.${sigB64u}`);
  } catch (e) {
    return err({
      code: "InvalidManifest",
      message: `Failed to sign Ed25519 capability token: ${String(e)}`,
      path: "capability_token",
    });
  }
}

/**
 * Verifies a scoped capability token's cryptographic signature, expiration (no 60s floor),
 * bedstoneId and repoKey binding, and required scope.
 */
export async function verifyCapabilityToken(
  token: string,
  config: CapabilityTokenVerifierConfig,
  requirements: VerifyCapabilityTokenRequirements = {},
): Promise<Result<CapabilityTokenPayload, BedstoneError>> {
  if (typeof token !== "string" || token.length === 0) {
    return err({
      code: "InsufficientRole",
      message: "Missing capability token",
    });
  }

  const parts = token.split(".");
  if (parts.length !== 4) {
    return err({
      code: "InvalidManifest",
      message: "Malformed capability token structure",
      path: "capability_token",
    });
  }
  const [version, algRaw, payloadB64u, sigB64u] = parts as [
    string,
    string,
    string,
    string,
  ];
  if (version !== CAPABILITY_TOKEN_VERSION) {
    return err({
      code: "InvalidManifest",
      message: `Unsupported capability token version "${version}"`,
      path: "capability_token",
    });
  }
  if (algRaw !== "hs256" && algRaw !== "ed25519") {
    return err({
      code: "InvalidManifest",
      message: `Unsupported capability token algorithm "${algRaw}"`,
      path: "capability_token",
    });
  }
  const algorithm: CapabilityTokenAlgorithm = algRaw;

  if (
    config.allowedAlgorithms !== undefined &&
    !config.allowedAlgorithms.includes(algorithm)
  ) {
    return err({
      code: "BindingMismatch",
      message: `Capability token algorithm "${algorithm}" is not permitted by verifier configuration`,
      field: "capability_token.algorithm",
      expected: config.allowedAlgorithms.join(","),
      actual: algorithm,
    });
  }

  const payloadBytesRes = base64UrlToBytes(payloadB64u);
  if (!payloadBytesRes.ok) {
    return err({
      code: "InvalidManifest",
      message: "Invalid base64url in capability token payload",
      path: "capability_token",
    });
  }
  const sigBytesRes = base64UrlToBytes(sigB64u);
  if (!sigBytesRes.ok) {
    return err({
      code: "InvalidManifest",
      message: "Invalid base64url in capability token signature",
      path: "capability_token",
    });
  }

  const payloadTextRes = utf8Decode(payloadBytesRes.value);
  if (!payloadTextRes.ok) {
    return err({
      code: "InvalidManifest",
      message: "Capability token payload is not valid UTF-8",
      path: "capability_token",
    });
  }
  let parsedPayload: unknown;
  try {
    parsedPayload = JSON.parse(payloadTextRes.value);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Capability token payload is not valid UTF-8 JSON",
      path: "capability_token",
    });
  }
  const payloadRes = validateTokenPayload(parsedPayload);
  if (!payloadRes.ok) {
    return payloadRes;
  }
  const payload = payloadRes.value;

  const signingInput = utf8Encode(`${version}.${algorithm}.${payloadB64u}`);

  if (algorithm === "hs256") {
    const resolved = config.resolveHmacKey
      ? await config.resolveHmacKey(payload.keyId)
      : config.resolveKey
        ? await config.resolveKey(payload.keyId, "hs256")
        : config.hmacSecret ?? null;
    if (resolved === null || resolved === undefined) {
      return err({
        code: "BindingMismatch",
        message: "HMAC capability token verification key is not configured",
        field: "capability_token",
      });
    }
    let hmacKey: CryptoKey;
    if (typeof resolved === "string" || resolved instanceof Uint8Array) {
      const kRes = await importHmacKey(resolved, "verify");
      if (!kRes.ok) return kRes;
      hmacKey = kRes.value;
    } else {
      if (
        resolved.type !== "secret" ||
        resolved.algorithm.name !== "HMAC" ||
        !resolved.usages.includes("verify")
      ) {
        return err({
          code: "BindingMismatch",
          message: "Resolved key for hs256 capability token must be an HMAC verify secret CryptoKey",
          field: "capability_token.algorithm",
        });
      }
      hmacKey = resolved;
    }
    let valid = false;
    try {
      valid = await crypto.subtle.verify(
        "HMAC",
        hmacKey,
        toArrayBuffer(sigBytesRes.value),
        toArrayBuffer(signingInput),
      );
    } catch {
      valid = false;
    }
    if (!valid) {
      return err({
        code: "BindingMismatch",
        message: "Invalid HMAC-SHA256 capability token signature",
        field: "capability_token",
      });
    }
  } else {
    const resolved = config.resolveEd25519Key
      ? await config.resolveEd25519Key(payload.keyId)
      : config.resolveKey
        ? await config.resolveKey(payload.keyId, "ed25519")
        : config.ed25519PublicKey ?? null;
    if (resolved === null || resolved === undefined) {
      return err({
        code: "BindingMismatch",
        message: "Ed25519 capability token verification key is not configured",
        field: "capability_token",
      });
    }
    let pubKey: CryptoKey;
    if (typeof resolved === "string") {
      const kRes = await importEd25519PublicKeyBase64Url(resolved);
      if (!kRes.ok) return kRes;
      pubKey = kRes.value;
    } else if (resolved instanceof Uint8Array) {
      const kRes = await importEd25519PublicKeyBase64Url(bytesToBase64Url(resolved));
      if (!kRes.ok) return kRes;
      pubKey = kRes.value;
    } else {
      if (
        resolved.type !== "public" ||
        resolved.algorithm.name !== "Ed25519" ||
        !resolved.usages.includes("verify")
      ) {
        return err({
          code: "BindingMismatch",
          message: "Resolved key for ed25519 capability token must be an Ed25519 verify public CryptoKey",
          field: "capability_token.algorithm",
        });
      }
      pubKey = resolved;
    }
    if (sigBytesRes.value.byteLength !== 64) {
      return err({
        code: "BindingMismatch",
        message: "Ed25519 capability token signature must be 64 bytes",
        field: "capability_token",
      });
    }
    let valid = false;
    try {
      valid = await crypto.subtle.verify(
        "Ed25519",
        pubKey,
        toArrayBuffer(sigBytesRes.value),
        toArrayBuffer(signingInput),
      );
    } catch {
      valid = false;
    }
    if (!valid) {
      return err({
        code: "BindingMismatch",
        message: "Invalid Ed25519 capability token signature",
        field: "capability_token",
      });
    }
  }

  const nowMs = requirements.nowMs ?? Date.now();
  if (nowMs >= payload.expiresAt) {
    return err({
      code: "KeyExpired",
      message: `Capability token for key "${payload.keyId}" expired at ${payload.expiresAt}`,
      signerId: payload.keyId,
      timestamp: nowMs,
      notAfter: payload.expiresAt,
    });
  }

  if (
    requirements.expectedBedstoneId !== undefined &&
    !constantTimeEqualString(payload.bedstoneId, requirements.expectedBedstoneId)
  ) {
    return err({
      code: "BindingMismatch",
      message: `Capability token bedstoneId "${payload.bedstoneId}" does not match repository "${requirements.expectedBedstoneId}"`,
      field: "bedstoneId",
      expected: requirements.expectedBedstoneId,
      actual: payload.bedstoneId,
    });
  }

  const { expectedRepoKey } = requirements;
  if (payload.repoKey === undefined) {
    if (requirements.requireRepoKey === true) {
      return err({
        code: "BindingMismatch",
        message: "Capability token has no repoKey, and this host requires one",
        field: "repoKey",
      });
    }
  } else if (
    expectedRepoKey !== undefined &&
    !(typeof expectedRepoKey === "string"
      ? payload.repoKey === expectedRepoKey
      : expectedRepoKey(payload.repoKey))
  ) {
    return err({
      code: "BindingMismatch",
      message: `Capability token repoKey "${payload.repoKey}" names a different repository`,
      field: "repoKey",
      actual: payload.repoKey,
    });
  }

  if (requirements.requiredScope !== undefined) {
    const allowed = Array.isArray(requirements.requiredScope)
      ? requirements.requiredScope
      : [requirements.requiredScope];
    const hasScope = allowed.some((s) => payload.scopes.includes(s));
    if (!hasScope) {
      return err({
        code: "InsufficientRole",
        message: `Capability token for key "${payload.keyId}" lacks required scope [${allowed.join(" | ")}]`,
        signerId: payload.keyId,
      });
    }
  }

  return ok(payload);
}

/** The verifier configured through Worker bindings, or null when no token key is bound. */
export function tokenVerifierConfigFromEnv(
  env: BedstoneEnv,
): CapabilityTokenVerifierConfig | null {
  const hmacSecret = env.BEDSTONE_TOKEN_HMAC_SECRET;
  const ed25519PublicKey = env.BEDSTONE_TOKEN_ED25519_PUBLIC_KEY;
  if (!hmacSecret && !ed25519PublicKey) return null;
  return {
    ...(hmacSecret ? { hmacSecret } : {}),
    ...(ed25519PublicKey ? { ed25519PublicKey } : {}),
  };
}

export function areTokensRequired(
  env: BedstoneEnv,
  config: CapabilityTokenVerifierConfig | null,
): boolean {
  if (env.BEDSTONE_REQUIRE_TOKENS === "false") return false;
  if (env.BEDSTONE_REQUIRE_TOKENS === "true") return true;
  return config !== null;
}

/**
 * Identifies one token in memory without keeping it. Only the signed part counts, so re-encoding the signature does not
 * produce a second identity.
 */
export function fingerprintCapabilityToken(token: string): Promise<string> {
  return sha256Hex(token.slice(0, token.lastIndexOf(".")));
}

export function extractBearerToken(request: Request): string | null {
  const header = request.headers.get("authorization");
  if (!header) return null;
  const trimmed = header.trim();
  if (!trimmed.toLowerCase().startsWith("bearer ")) {
    return null;
  }
  const token = trimmed.slice(7).trim();
  return token.length > 0 ? token : null;
}
