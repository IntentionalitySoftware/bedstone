/**
 * Deterministic seeded PRNG (Mulberry32) for reproducible fuzzing & benchmarks.
 * Runtime-agnostic: works identically in Node 24, Bun 1.4.4, and Cloudflare workerd.
 */
export class SeededPrng {
  private state: number;
  readonly seed: number;

  constructor(seed: number) {
    this.seed = seed >>> 0;
    this.state = this.seed === 0 ? 0x9e3779b9 : this.seed;
  }

  /** Returns a uniform float in [0, 1). */
  next(): number {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  /** Returns an integer in [0, maxExclusive). */
  int(maxExclusive: number): number {
    if (maxExclusive <= 0) return 0;
    return Math.floor(this.next() * maxExclusive);
  }

  /** Returns an integer in [min, max] inclusive. */
  range(min: number, max: number): number {
    return min + this.int(max - min + 1);
  }

  /** Returns true with probability p (default 0.5). */
  bool(p = 0.5): boolean {
    return this.next() < p;
  }

  /** Picks one element from a non-empty readonly array. */
  pick<T>(items: readonly T[]): T {
    if (items.length === 0) {
      throw new Error("Cannot pick from empty array");
    }
    return items[this.int(items.length)]!;
  }

  /** Picks from weighted choices. */
  weighted<T>(items: readonly { readonly weight: number; readonly value: T }[]): T {
    let total = 0;
    for (const item of items) total += item.weight;
    let r = this.next() * total;
    for (const item of items) {
      r -= item.weight;
      if (r <= 0) return item.value;
    }
    return items[items.length - 1]!.value;
  }

  /** Generates a deterministic byte array of length n. */
  bytes(n: number): Uint8Array {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      out[i] = this.int(256);
    }
    return out;
  }

  /** Generates a deterministic lowercase hex string of length hexChars. */
  hex(hexChars: number): string {
    const alphabet = "0123456789abcdef";
    let out = "";
    for (let i = 0; i < hexChars; i++) {
      out += alphabet[this.int(16)]!;
    }
    return out;
  }

  /** Generates a deterministic ASCII identifier string. */
  ident(prefix: string, len = 8): string {
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    let out = prefix;
    for (let i = 0; i < len; i++) {
      out += alphabet[this.int(alphabet.length)]!;
    }
    return out;
  }

  /** Returns a child PRNG with derived deterministic seed. */
  fork(salt: number): SeededPrng {
    return new SeededPrng((this.state ^ Math.imul(salt >>> 0, 0x85ebca6b)) >>> 0);
  }
}

export function parseCliFlagInt(
  argv: readonly string[],
  name: string,
  defaultValue: number,
): number {
  const prefix = `--${name}=`;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith(prefix)) {
      const parsed = Number.parseInt(arg.slice(prefix.length), 10);
      if (Number.isFinite(parsed)) return parsed;
    } else if (arg === `--${name}` && i + 1 < argv.length) {
      const parsed = Number.parseInt(argv[i + 1]!, 10);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return defaultValue;
}

export function hasCliFlag(argv: readonly string[], name: string): boolean {
  return argv.includes(`--${name}`);
}
