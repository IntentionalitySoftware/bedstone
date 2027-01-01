import { err, ok, type BedstoneError, type Result } from "@bedstone/core";
import { payloadTooLarge, rateLimited, type ResourceLimits } from "./resources.js";

/** How long a body may be silent, and how long it may take in all. */
const BODY_IDLE_TIMEOUT_MS = 10_000;
const BODY_READ_TIMEOUT_MS = 120_000;
/** A body that is not a priority may only push out bodies that have been silent for this long. */
const STALLED_BODY_MS = 1_000;
/** Bodies that may be arriving at once, as a multiple of `maxConcurrentOperations`. */
const ARRIVING_BODIES_PER_OPERATION = 8;
/** Revocations of the largest permitted size that fit in the bytes held back above `maxInFlightBytes`. */
const PRIORITY_BODIES = 4;

/** Request and response bytes held in memory. */
export class ByteBudget {
  private used = 0;

  tryReserve(bytes: number, max: number): boolean {
    if (this.used + bytes > max) return false;
    this.used += bytes;
    return true;
  }

  release(bytes: number): void {
    this.used -= bytes;
  }
}

/** Bytes that are held until `release`, which may be called more than once. */
export class Reservation {
  private bytes = 0;
  private released = false;

  constructor(private readonly budget: ByteBudget) {}

  add(bytes: number, max: number): boolean {
    if (this.released || !this.budget.tryReserve(bytes, max)) return false;
    this.bytes += bytes;
    return true;
  }

  release(): void {
    if (this.released) return;
    this.released = true;
    this.budget.release(this.bytes);
  }
}

/** Refuses a request by its declared size, before its body is read. */
export function checkDeclaredSize(request: Request, maxBytes: number): BedstoneError | undefined {
  const declared = request.headers.get("content-length")?.trim() ?? "";
  return /^[0-9]+$/.test(declared) && Number(declared) > maxBytes ? tooLarge(maxBytes) : undefined;
}

function tooLarge(maxBytes: number): BedstoneError {
  return payloadTooLarge(`The request body is over ${maxBytes} bytes`);
}

type ChunkOutcome =
  | { readonly status: "chunk"; readonly value: Uint8Array }
  | { readonly status: "done" | "timeout" | "evicted" };

/** Waits for the next chunk, but never longer than `waitMs` and never past an eviction. */
async function readChunk(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  waitMs: number,
  evicted: Promise<void>,
): Promise<ChunkOutcome> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race<ChunkOutcome>([
      reader.read().then(({ done, value }) => (done ? { status: "done" } : { status: "chunk", value: value! })),
      new Promise((resolve) => {
        timer = setTimeout(() => resolve({ status: "timeout" }), Math.max(0, waitMs));
      }),
      evicted.then(() => ({ status: "evicted" })),
    ]);
  } finally {
    clearTimeout(timer ?? null);
  }
}

interface ArrivingBody {
  readonly reservation: Reservation;
  lastChunkAtMs: number;
  readonly evict: () => void;
}

export interface ReceivedBody {
  readonly bytes: Uint8Array;
  /** Gives the bytes back to the budget. The caller must call it. */
  readonly release: () => void;
}

/**
 * Buffers request bodies without letting slow senders starve anyone else. A body that is still arriving holds bytes
 * but no operation slot, has to keep making progress, and is the first thing dropped when bytes run short. A JSON body
 * of up to the size of the largest revocation may use bytes held back for it and push out any other body, so stalled
 * uploads cannot keep a revocation out. What a body holds is unknown until it is read, so size decides.
 */
export class BodyIntake {
  private readonly arriving = new Set<ArrivingBody>();

  constructor(
    private readonly budget: ByteBudget,
    private readonly limits: ResourceLimits,
  ) {}

  async read(request: Request, maxBytes: number, { json }: { readonly json: boolean }): Promise<Result<ReceivedBody>> {
    const declared = checkDeclaredSize(request, maxBytes);
    if (declared) return err(declared);
    const reservation = new Reservation(this.budget);
    const release = (): void => reservation.release();
    if (request.body === null) return ok({ bytes: new Uint8Array(0), release });

    if (this.arriving.size >= this.limits.maxConcurrentOperations * ARRIVING_BODIES_PER_OPERATION) this.evictIdle(0);
    let evict!: () => void;
    const evicted = new Promise<void>((resolve) => (evict = resolve));
    const startedAtMs = Date.now();
    const body: ArrivingBody = { reservation, lastChunkAtMs: startedAtMs, evict };
    this.arriving.add(body);

    const reader = request.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
    const refuse = (error: BedstoneError): Result<never> => {
      release();
      void reader.cancel().catch(() => {});
      return err(error);
    };
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const waitMs = Math.min(BODY_IDLE_TIMEOUT_MS, startedAtMs + BODY_READ_TIMEOUT_MS - Date.now());
        const chunk = await readChunk(reader, waitMs, evicted);
        if (!this.arriving.has(body)) {
          return refuse(rateLimited("The body was dropped while it stalled, so that other requests could proceed", 1_000));
        }
        if (chunk.status === "done") break;
        if (chunk.status !== "chunk") {
          return refuse({ code: "InvalidManifest", message: "The request body did not arrive in time" });
        }
        body.lastChunkAtMs = Date.now();
        total += chunk.value.length;
        if (total > maxBytes) return refuse(tooLarge(maxBytes));
        if (!this.reserve(body, chunk.value.length, json && total <= this.limits.maxManifestBytesByKind.revocation)) {
          return refuse(rateLimited("The host holds as many request bytes as it allows", 1_000));
        }
        chunks.push(chunk.value);
      }
    } catch {
      return refuse({ code: "InvalidManifest", message: "The request body could not be read" });
    } finally {
      this.arriving.delete(body);
    }
    if (chunks.length === 1) return ok({ bytes: chunks[0]!, release });
    const bytes = new Uint8Array(total);
    let at = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, at);
      at += chunk.length;
    }
    return ok({ bytes, release });
  }

  private reserve(body: ArrivingBody, bytes: number, priority: boolean): boolean {
    const { maxInFlightBytes, maxManifestBytesByKind } = this.limits;
    const max = maxInFlightBytes + (priority ? PRIORITY_BODIES * maxManifestBytesByKind.revocation : 0);
    while (!body.reservation.add(bytes, max)) {
      if (!this.evictIdle(priority ? 0 : STALLED_BODY_MS, body)) return false;
    }
    return true;
  }

  private evictIdle(minIdleMs: number, except?: ArrivingBody): boolean {
    let victim: ArrivingBody | undefined;
    for (const candidate of this.arriving) {
      if (candidate !== except && (!victim || candidate.lastChunkAtMs < victim.lastChunkAtMs)) victim = candidate;
    }
    if (!victim || Date.now() - victim.lastChunkAtMs < minIdleMs) return false;
    this.arriving.delete(victim);
    victim.reservation.release();
    victim.evict();
    return true;
  }
}
