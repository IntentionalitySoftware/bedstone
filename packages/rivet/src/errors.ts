import { errorHttpStatus, type BedstoneError, type PlainError } from "@bedstone/core";

export type Refusal = { readonly ok: false; readonly error: BedstoneError };

export function refuse(code: PlainError["code"], message: string, detail: Partial<PlainError> = {}): Refusal {
  return { ok: false, error: { code, message, ...detail } };
}

export const invalidRequest = (message: string, path?: string): Refusal =>
  refuse("InvalidManifest", message, path === undefined ? {} : { path });

/** Says nothing about the repository or about what is wrong with the token (§21.8). */
export const unauthorized = (): Refusal => refuse("Unauthorized", "This request needs a valid access token for this repository");

export const forbidden = (): Refusal => refuse("Forbidden", "The access token does not cover this request");

export function rateLimited(message: string, retryAfterMs: number): Refusal {
  return { ok: false, error: { code: "RateLimited", message, retryAfterMs: Math.max(1, Math.ceil(retryAfterMs)) } };
}

export function stageCollected(digest: string): Refusal {
  return { ok: false, error: { code: "StageCollected", message: `The host collected ${digest}`, digest } };
}

export function blobUnavailable(sha256: string): Refusal {
  return { ok: false, error: { code: "BlobUnavailable", message: `Blob ${sha256} is not available`, sha256 } };
}

export const httpStatusOf = (error: BedstoneError): number => errorHttpStatus(error.code);

/** RivetKit replaces SQLite's message with a generic one and keeps the original in `metadata.error`. */
export function isDatabaseFull(error: unknown): boolean {
  for (let current = error; current instanceof Error; current = current.cause) {
    const { metadata } = current as { metadata?: { error?: unknown } | null };
    if (/database or disk is full/i.test(`${current.message} ${String(metadata?.error ?? "")}`)) return true;
  }
  return false;
}
