import {
  base64UrlToBytes,
  bytesToBase64Url,
  errorHttpStatus,
  isDigest,
  isRefName,
  utf8Decode,
  utf8Encode,
  type BedstoneError,
  type Result,
  type Subject,
} from "@bedstone/core";

/** Ends a request with an error of §20. */
export class Refusal extends Error {
  override readonly name = "Refusal";
  constructor(readonly error: BedstoneError) {
    super(error.message);
  }
}

export function refuse(error: BedstoneError): never {
  throw new Refusal(error);
}

export function must<T>(result: Result<T, BedstoneError>): T {
  return result.ok ? result.value : refuse(result.error);
}

export const invalid = (message: string, path?: string): BedstoneError => ({
  code: "InvalidManifest",
  message,
  ...(path !== undefined ? { path } : {}),
});
export const notFound = (message: string): BedstoneError => ({ code: "NotFound", message });

/** For a fault of the host itself. §20 has one code for those, and what went wrong is in the log of the host. */
export const unexpected = (): BedstoneError => ({ code: "CorruptProjection", message: "The host could not finish the request" });

/**
 * Whether the platform says that a Durable Object moved or has too much to do. The same request may work next time, so
 * the host answers `RateLimited` and not that something is broken.
 */
export function isTransient(cause: unknown): boolean {
  const { retryable, overloaded } = Object(cause) as { readonly retryable?: boolean; readonly overloaded?: boolean };
  return retryable === true || overloaded === true;
}

const JSON_TYPE = "application/json; charset=utf-8";

export function errorResponse(error: BedstoneError): Response {
  const headers = new Headers({ "content-type": JSON_TYPE, "cache-control": "no-store" });
  if (error.code === "RateLimited") headers.set("retry-after", String(Math.ceil(error.retryAfterMs / 1_000)));
  return new Response(JSON.stringify({ ok: false, error }), { status: errorHttpStatus(error.code), headers });
}

/** A success without a validator. It is never stored by a cache (§21.1). */
export const valueResponse = (value: unknown): Response => textResponse(successBody(value));

export function textResponse(body: string): Response {
  return new Response(body, { headers: { "content-type": JSON_TYPE, "cache-control": "no-store" } });
}

/** How a response may be reused. What a digest fixes never changes. What a ref names does. */
export type Reuse = "immutable" | "revalidate";

const CACHE_CONTROL: Readonly<Record<Reuse, string>> = {
  immutable: "private, max-age=31536000, immutable",
  revalidate: "private, no-cache",
};

function matches(request: Request, tag: string): boolean {
  const given = request.headers.get("if-none-match");
  return given !== null && given.split(",").some((item) => ["*", tag].includes(item.trim().replace(/^W\//, "")));
}

/** A response with a strong validator. The caller is authenticated before this runs. */
export async function validatedResponse(
  request: Request,
  { tag, reuse, type = JSON_TYPE, headers: extra = {} }: {
    readonly tag: string;
    readonly reuse: Reuse;
    readonly type?: string;
    readonly headers?: Readonly<Record<string, string>>;
  },
  body: () => BodyInit | Promise<BodyInit>,
): Promise<Response> {
  const etag = `"${tag}"`;
  const headers = { ...extra, etag, "cache-control": CACHE_CONTROL[reuse] };
  if (matches(request, etag)) return new Response(null, { status: 304, headers });
  return new Response(await body(), { headers: { ...headers, "content-type": type } });
}

export const successBody = (value: unknown): string => JSON.stringify({ ok: true, value });

/** The query of a request. An unknown, repeated, or malformed parameter is `InvalidManifest` (§21.1). */
export class Query {
  private readonly values = new Map<string, string>();

  constructor(url: URL, known: readonly string[]) {
    for (const [name, value] of url.searchParams) {
      if (!known.includes(name)) refuse(invalid(`Unknown parameter ${name}`, name));
      if (this.values.has(name)) refuse(invalid(`Parameter ${name} is repeated`, name));
      this.values.set(name, value);
    }
  }

  has(name: string): boolean {
    return this.values.has(name);
  }

  text(name: string): string | undefined {
    return this.values.get(name);
  }

  required(name: string): string {
    return this.values.get(name) ?? refuse(invalid(`Parameter ${name} is required`, name));
  }

  private checked(name: string, isValid: (value: string) => boolean, expected: string): string | undefined {
    const value = this.values.get(name);
    if (value !== undefined && !isValid(value)) refuse(invalid(`${name} is ${expected}`, name));
    return value;
  }

  integer(name: string, min = 0, max = Number.MAX_SAFE_INTEGER): number | undefined {
    const isValid = (value: string): boolean =>
      /^(?:0|[1-9][0-9]{0,15})$/.test(value) && Number(value) >= min && Number(value) <= max;
    const value = this.checked(name, isValid, `an integer from ${min} to ${max}`);
    return value === undefined ? undefined : Number(value);
  }

  flag(name: string): boolean {
    return this.checked(name, (value) => value === "true" || value === "false", "true or false") === "true";
  }

  digest(name: string): string | undefined {
    return this.checked(name, isDigest, "a 64-character lowercase hex digest");
  }

  logId(name: string): string | undefined {
    return this.checked(name, (value) => /^[0-9a-f]{32}$/.test(value), "a log ID");
  }

  fingerprint(name: string): string | undefined {
    return this.checked(name, (value) => /^sha256:[0-9a-f]{64}$/.test(value), "a state fingerprint");
  }

  keyId(name: string): string | undefined {
    return this.checked(name, (value) => /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$/.test(value), "a key ID");
  }

  ref(name: string): string | undefined {
    return this.checked(name, isRefName, "a ref name");
  }

  /** Exactly one of `digest` and `ref` (§18). There is no default. */
  subject(): Subject {
    const [digest, ref] = [this.digest("digest"), this.ref("ref")];
    if (digest !== undefined && ref === undefined) return { digest };
    if (ref !== undefined && digest === undefined) return { ref };
    return refuse(invalid("Exactly one of digest and ref is required"));
  }

  /** The members that were given, as a filter or a bound of core. */
  given<T extends object>(members: T): Partial<T> {
    return Object.fromEntries(Object.entries(members).filter(([, value]) => value !== undefined)) as Partial<T>;
  }
}

export function encodeCursor(parts: readonly (string | number)[]): string {
  return bytesToBase64Url(utf8Encode(JSON.stringify(parts)));
}

export function decodeCursor(cursor: string): readonly unknown[] {
  const bytes = base64UrlToBytes(cursor);
  const text = bytes.ok ? utf8Decode(bytes.value) : bytes;
  try {
    const parts: unknown = text.ok ? JSON.parse(text.value) : undefined;
    if (Array.isArray(parts)) return parts;
  } catch {
    // Handled below, like every other malformed cursor.
  }
  return refuse(invalid("The cursor is malformed", "cursor"));
}
