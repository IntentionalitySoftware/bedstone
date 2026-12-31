import { err, ok, type BedstoneError, type Result } from "@bedstone/core";
import {
  capacityExceededError,
  payloadTooLargeError,
  PRIORITY_IN_FLIGHT_BYTES,
  type BedstoneHostError,
  type CapacityBand,
  type InFlightReservation,
  type InFlightReservationManager,
  type PayloadTooLargeError,
  type ResolvedBedstoneResourceLimits,
} from "./resources.js";

/** Decodes a URL path, or returns null when its percent-encoding is malformed. */
export function decodePathname(pathname: string): string | null {
  try {
    return decodeURIComponent(pathname);
  } catch {
    return null;
  }
}

export function invalidPathEncodingError(): BedstoneError {
  return {
    code: "InvalidManifest",
    message: "Invalid percent-encoding in request path",
    path: "path",
  };
}

export type BodyResource = "json_body" | "blob_body";

/**
 * A JSON body up to this size may use the bytes held back above `maxInFlightBytes` and push out any body that is still
 * arriving. What a body holds is unknown until it is read, so this is sized for a key containment policy.
 */
export const PRIORITY_BODY_BYTES = 1024 * 1024;
/** A larger body may only push out bodies that have been silent for at least this long. */
const STALLED_BODY_MS = 1_000;
/** Bodies that may be arriving at once, as a multiple of `maxConcurrentOperations`. */
const ARRIVING_BODIES_PER_OPERATION = 8;

interface ArrivingBody {
  readonly reservation: InFlightReservation;
  lastChunkAtMs: number;
  readonly evict: () => void;
}

export function bodyTooLargeError(params: {
  readonly maxBytes: number;
  readonly actualBytes?: number;
  readonly resource: BodyResource;
  readonly capacityBand?: CapacityBand;
}): PayloadTooLargeError {
  return payloadTooLargeError({
    resource: params.resource,
    limitBytes: params.maxBytes,
    actualBytes: params.actualBytes,
    capacityBand: params.capacityBand,
    message:
      params.actualBytes !== undefined
        ? `Request body (${params.actualBytes} bytes) exceeds maximum allowed size of ${params.maxBytes} bytes`
        : `Request body exceeds maximum allowed size of ${params.maxBytes} bytes`,
    nextAction:
      params.resource === "json_body"
        ? "Upload large blobs separately via PUT /blobs and submit a manifest-only POST /artifacts request"
        : "Reduce blob size below limitBytes or split large content into smaller files",
  });
}

export function checkDeclaredBodySize(
  request: Request,
  maxBytes: number,
  resource: BodyResource,
  capacityBand?: CapacityBand,
): Result<void, PayloadTooLargeError> {
  const declared = request.headers.get("content-length")?.trim();
  if (declared === undefined || !/^[0-9]+$/.test(declared)) return ok(undefined);
  const actualBytes = Number(declared);
  return actualBytes > maxBytes
    ? err(bodyTooLargeError({ maxBytes, actualBytes, resource, capacityBand }))
    : ok(undefined);
}

type ChunkOutcome =
  | { readonly status: "chunk"; readonly value: Uint8Array }
  | { readonly status: "done" | "timeout" | "evicted" };

/** Waits for the next body chunk, but never longer than `waitMs` and never past an eviction. */
async function readChunk(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  waitMs: number,
  evicted?: Promise<void>,
): Promise<ChunkOutcome> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race<ChunkOutcome>([
      reader
        .read()
        .then(({ done, value }) =>
          done
            ? { status: "done" }
            : { status: "chunk", value: value ?? new Uint8Array(0) },
        ),
      new Promise((resolve) => {
        timer = setTimeout(() => resolve({ status: "timeout" }), Math.max(0, waitMs));
      }),
      ...(evicted !== undefined
        ? [evicted.then((): ChunkOutcome => ({ status: "evicted" }))]
        : []),
    ]);
  } finally {
    clearTimeout(timer ?? null);
  }
}

/** Reads and drops the body of a request that is already refused, within the same time limits as an accepted one. */
export async function discardBody(
  request: Request,
  maxBytes: number,
  limits: ResolvedBedstoneResourceLimits,
): Promise<void> {
  if (request.body === null || request.bodyUsed) return;
  const reader = request.body.getReader();
  const deadline = Date.now() + limits.bodyReadTimeoutMs;
  let discarded = 0;
  try {
    while (discarded <= maxBytes) {
      const chunk = await readChunk(
        reader,
        Math.min(limits.bodyIdleTimeoutMs, deadline - Date.now()),
      );
      if (chunk.status === "done") return;
      if (chunk.status !== "chunk") break;
      discarded += chunk.value.byteLength;
    }
  } catch {
    return;
  }
  void reader.cancel().catch(() => {});
}

/**
 * Buffers request bodies without letting slow senders starve anyone else. A body that is still arriving holds bytes
 * but no operation slot, has to keep making progress, and is the first thing dropped when bytes run short.
 */
export class RequestBodyIntake {
  private readonly arriving = new Set<ArrivingBody>();

  constructor(private readonly reservations: InFlightReservationManager) {}

  /** On success the caller owns the reservation and must release it. */
  async read(
    request: Request,
    maxBytes: number,
    resource: BodyResource,
    limits: ResolvedBedstoneResourceLimits,
    band: CapacityBand,
  ): Promise<
    Result<
      { readonly bytes: Uint8Array; readonly reservation: InFlightReservation },
      BedstoneHostError
    >
  > {
    const declared = checkDeclaredBodySize(request, maxBytes, resource, band);
    if (!declared.ok) return declared;
    const reservation = this.reservations.open();
    if (request.body === null) {
      return ok({ bytes: new Uint8Array(0), reservation });
    }

    if (
      this.arriving.size >=
      limits.maxConcurrentOperations * ARRIVING_BODIES_PER_OPERATION
    ) {
      this.evictLongestIdle(0);
    }
    let evict!: () => void;
    const evicted = new Promise<void>((resolve) => {
      evict = resolve;
    });
    const declaredBytes = Number(request.headers.get("content-length") ?? 0);
    const mayBePriority = resource === "json_body" && !(declaredBytes > PRIORITY_BODY_BYTES);
    const startedAtMs = Date.now();
    const body: ArrivingBody = { reservation, lastChunkAtMs: startedAtMs, evict };
    this.arriving.add(body);

    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    const refuse = (error: BedstoneHostError): Result<never, BedstoneHostError> => {
      reservation.release();
      void reader.cancel().catch(() => {});
      return err(error);
    };
    try {
      while (true) {
        const chunk = await readChunk(
          reader,
          Math.min(
            limits.bodyIdleTimeoutMs,
            startedAtMs + limits.bodyReadTimeoutMs - Date.now(),
          ),
          evicted,
        );
        const wasEvicted = !this.arriving.has(body);
        if (chunk.status === "done" && !wasEvicted) break;
        if (chunk.status !== "chunk" || wasEvicted) {
          return refuse(
            capacityExceededError({
              resource: "request_body",
              capacityBand: band,
              retryable: true,
              retryAfterMs: 1_000,
              message:
                chunk.status === "timeout"
                  ? "Request body did not arrive in time"
                  : "Request body was dropped while stalled so that other requests could proceed",
              nextAction: "Retry and send the whole body without pausing",
              httpStatus: 408,
            }),
          );
        }
        body.lastChunkAtMs = Date.now();
        if (chunk.value.byteLength === 0) continue;
        totalBytes += chunk.value.byteLength;
        if (totalBytes > maxBytes) {
          return refuse(
            bodyTooLargeError({
              maxBytes,
              actualBytes: totalBytes,
              resource,
              capacityBand: band,
            }),
          );
        }
        const reserved = this.reserve(
          body,
          chunk.value.byteLength,
          mayBePriority && totalBytes <= PRIORITY_BODY_BYTES,
          limits,
          band,
        );
        if (!reserved.ok) return refuse(reserved.error);
        chunks.push(chunk.value);
      }
    } catch (error) {
      reservation.release();
      throw error;
    } finally {
      this.arriving.delete(body);
    }

    if (chunks.length === 1) return ok({ bytes: chunks[0]!, reservation });
    const bytes = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return ok({ bytes, reservation });
  }

  private reserve(
    body: ArrivingBody,
    byteLength: number,
    priority: boolean,
    limits: ResolvedBedstoneResourceLimits,
    band: CapacityBand,
  ): Result<void, BedstoneHostError> {
    const maxBytes =
      limits.maxInFlightBytes + (priority ? PRIORITY_IN_FLIGHT_BYTES : 0);
    let reserved = body.reservation.addBytes(byteLength, maxBytes, band);
    while (
      !reserved.ok &&
      this.evictLongestIdle(priority ? 0 : STALLED_BODY_MS, body)
    ) {
      reserved = body.reservation.addBytes(byteLength, maxBytes, band);
    }
    return reserved;
  }

  private evictLongestIdle(minIdleMs: number, except?: ArrivingBody): boolean {
    let victim: ArrivingBody | undefined;
    for (const candidate of this.arriving) {
      if (candidate === except) continue;
      if (victim === undefined || candidate.lastChunkAtMs < victim.lastChunkAtMs) {
        victim = candidate;
      }
    }
    if (victim === undefined || Date.now() - victim.lastChunkAtMs < minIdleMs) {
      return false;
    }
    this.arriving.delete(victim);
    victim.reservation.release();
    victim.evict();
    return true;
  }
}
