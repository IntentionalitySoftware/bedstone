import { LIMITS, ok, type Result } from "@bedstone/core";
import { rateLimited, refuse, type Refusal } from "./errors.js";
import type { Limits } from "./limits.js";
import type { ByteBudget } from "./rates.js";

/**
 * Bytes above `maxInFlightBytes` for bodies that may turn out to be a policy or a revocation, which no quota may keep
 * out (§21.6). A body reveals its kind only once it is read.
 */
export const PRIORITY_BYTES = 4 * LIMITS.manifestBytes;
/** An ordinary body may only push out bodies that have been silent for this long. */
const STALLED_MS = 1_000;
const MAX_ARRIVING_BODIES = 256;

/** About how many bytes a value takes as JSON, without writing it out. Bytes become base64url (§2.4). */
export function jsonBytes(value: unknown): number {
  if (typeof value === "string") return value.length + 2;
  if (value instanceof Uint8Array) return Math.ceil((value.length * 4) / 3) + 2;
  if (typeof value !== "object" || value === null) return 8;
  let total = 2;
  if (Array.isArray(value)) for (const item of value) total += jsonBytes(item) + 1;
  else for (const [name, member] of Object.entries(value)) if (member !== undefined) total += name.length + 4 + jsonBytes(member);
  return total;
}

/** Bytes of one request that are counted against the budget until they are released. */
export class Held {
  bytes = 0;
  private released = false;

  constructor(private readonly budget: ByteBudget) {}

  add(bytes: number, extra = 0): Refusal | undefined {
    const refused = this.budget.add(bytes, extra);
    if (!refused) this.bytes += bytes;
    return refused;
  }

  release(): void {
    if (this.released) return;
    this.released = true;
    this.budget.release(this.bytes);
  }
}

interface Arriving {
  readonly held: Held;
  lastChunkAt: number;
  readonly evict: () => void;
}

type Chunk = { readonly status: "chunk"; readonly value: Uint8Array } | { readonly status: "done" | "timeout" | "evicted" };

async function readChunk(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  waitMs: number,
  evicted?: Promise<void>,
): Promise<Chunk> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race<Chunk>([
      reader
        .read()
        .then(({ done, value }) => (done ? { status: "done" } : { status: "chunk", value: value ?? new Uint8Array(0) })),
      new Promise((resolve) => {
        timer = setTimeout(() => resolve({ status: "timeout" }), Math.max(0, waitMs));
      }),
      ...(evicted ? [evicted.then((): Chunk => ({ status: "evicted" }))] : []),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function tooLarge(maxBytes: number): Refusal {
  return refuse("PayloadTooLarge", `The request body has at most ${maxBytes} bytes`);
}

/** Reads and drops the body of a request that is already refused, within the limits of an accepted one. */
export async function discardBody(request: Request, maxBytes: number, { timeouts }: Limits): Promise<void> {
  if (request.body === null || request.bodyUsed) return;
  const reader = request.body.getReader();
  const deadline = Date.now() + timeouts.bodyReadTimeoutMs;
  let discarded = 0;
  try {
    while (discarded <= maxBytes) {
      const chunk = await readChunk(reader, Math.min(timeouts.bodyIdleTimeoutMs, deadline - Date.now()));
      if (chunk.status === "done") return;
      if (chunk.status !== "chunk") break;
      discarded += chunk.value.length;
    }
  } catch {
    return;
  }
  void reader.cancel().catch(() => {});
}

/**
 * Buffers request bodies without letting slow senders starve anyone else. A body that is still arriving has to keep
 * making progress, and it is the first thing dropped when bytes run short.
 */
export class BodyIntake {
  private readonly arriving = new Set<Arriving>();

  constructor(
    private readonly budget: ByteBudget,
    private readonly limits: Limits,
  ) {}

  /** On success the caller owns `held` and must release it. */
  async read(
    request: Request,
    maxBytes: number,
    mayBeGovernance: boolean,
  ): Promise<Result<{ readonly bytes: Uint8Array; readonly held: Held }>> {
    const declared = Number(request.headers.get("content-length") ?? 0);
    if (declared > maxBytes) return tooLarge(maxBytes);
    const held = new Held(this.budget);
    if (request.body === null) return ok({ bytes: new Uint8Array(0), held });

    if (this.arriving.size >= MAX_ARRIVING_BODIES) this.evictLongestIdle(0);
    let evict!: () => void;
    const evicted = new Promise<void>((resolve) => (evict = resolve));
    const { bodyIdleTimeoutMs, bodyReadTimeoutMs } = this.limits.timeouts;
    const startedAt = Date.now();
    const body: Arriving = { held, lastChunkAt: startedAt, evict };
    this.arriving.add(body);

    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    const stop = (refusal: Refusal): Refusal => {
      held.release();
      void reader.cancel().catch(() => {});
      return refusal;
    };
    try {
      while (true) {
        const waitMs = Math.min(bodyIdleTimeoutMs, startedAt + bodyReadTimeoutMs - Date.now());
        const chunk = await readChunk(reader, waitMs, evicted);
        const dropped = !this.arriving.has(body);
        if (chunk.status === "done" && !dropped) break;
        if (chunk.status !== "chunk" || dropped) return stop(rateLimited("The request body did not arrive in time", 1_000));
        body.lastChunkAt = Date.now();
        total += chunk.value.length;
        if (total > maxBytes) return stop(tooLarge(maxBytes));
        const refused = this.hold(body, chunk.value.length, mayBeGovernance && total <= LIMITS.manifestBytes);
        if (refused) return stop(refused);
        chunks.push(chunk.value);
      }
    } catch (error) {
      held.release();
      throw error;
    } finally {
      this.arriving.delete(body);
    }
    return ok({ bytes: chunks.length === 1 ? chunks[0]! : new Uint8Array(Buffer.concat(chunks)), held });
  }

  private hold(body: Arriving, bytes: number, priority: boolean): Refusal | undefined {
    const extra = priority ? PRIORITY_BYTES : 0;
    let refused = body.held.add(bytes, extra);
    while (refused && this.evictLongestIdle(priority ? 0 : STALLED_MS, body)) refused = body.held.add(bytes, extra);
    return refused;
  }

  private evictLongestIdle(minIdleMs: number, except?: Arriving): boolean {
    let victim: Arriving | undefined;
    for (const candidate of this.arriving) {
      if (candidate !== except && (!victim || candidate.lastChunkAt < victim.lastChunkAt)) victim = candidate;
    }
    if (!victim || Date.now() - victim.lastChunkAt < minIdleMs) return false;
    this.arriving.delete(victim);
    victim.held.release();
    victim.evict();
    return true;
  }
}
