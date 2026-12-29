import type {
  ArtifactKind,
  EcdsaP256PublicKeyJwk,
  Ed25519PublicKeyJwk,
} from "./types.js";

export interface ClockPort {
  now(): number;
}

export interface BlobStorePort {
  get(sha256: string): Promise<Uint8Array | null>;
  put(sha256: string, bytes: Uint8Array): Promise<void>;
  has(sha256: string): Promise<boolean>;
}

export interface CryptoPort {
  sha256(data: Uint8Array): Promise<Uint8Array>;
  signEd25519(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array>;
  verifyEd25519(
    publicKey: CryptoKey,
    signature: Uint8Array,
    data: Uint8Array,
  ): Promise<boolean>;
  verifyEcdsaP256(
    publicKey: CryptoKey,
    signatureP1363: Uint8Array,
    data: Uint8Array,
  ): Promise<boolean>;
  importEd25519PublicKey(
    key: Uint8Array | Ed25519PublicKeyJwk,
  ): Promise<CryptoKey>;
  importEcdsaP256PublicKey(
    key: Uint8Array | EcdsaP256PublicKeyJwk,
  ): Promise<CryptoKey>;
}

export interface BedstoneEvent {
  readonly bedstoneId: string;
  readonly seq?: number;
  readonly digest: string;
  readonly kind: ArtifactKind;
  readonly ref?: string;
  readonly actorKeyId: string;
  readonly summary?: string;
  readonly occurredAt: number;
}

export interface EventEmitterPort {
  emit(event: BedstoneEvent): Promise<void> | void;
}

export interface BedstonePorts {
  readonly clock: ClockPort;
  readonly blobs: BlobStorePort;
  readonly crypto: CryptoPort;
  readonly events: EventEmitterPort;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function createSystemClock(): ClockPort {
  return {
    now: () => Date.now(),
  };
}

export function createFixedClock(initialMs: number): ClockPort & {
  set(ms: number): void;
  advance(deltaMs: number): void;
} {
  let current = initialMs;
  return {
    now: () => current,
    set(ms: number) {
      current = ms;
    },
    advance(deltaMs: number) {
      current += deltaMs;
    },
  };
}

export function createMemoryBlobStore(
  initial?: ReadonlyMap<string, Uint8Array> | Readonly<Record<string, Uint8Array>>,
): BlobStorePort & { readonly entries: Map<string, Uint8Array> } {
  const entries = new Map<string, Uint8Array>();
  if (initial instanceof Map) {
    for (const [key, value] of initial.entries()) {
      entries.set(key, new Uint8Array(value));
    }
  } else if (initial) {
    for (const [key, value] of Object.entries(initial)) {
      entries.set(key, new Uint8Array(value));
    }
  }
  return {
    entries,
    async get(sha256: string): Promise<Uint8Array | null> {
      const value = entries.get(sha256);
      return value ? new Uint8Array(value) : null;
    },
    async put(sha256: string, bytes: Uint8Array): Promise<void> {
      entries.set(sha256, new Uint8Array(bytes));
    },
    async has(sha256: string): Promise<boolean> {
      return entries.has(sha256);
    },
  };
}

export function createWebCryptoPort(): CryptoPort {
  const subtle = globalThis.crypto.subtle;
  return {
    async sha256(data: Uint8Array): Promise<Uint8Array> {
      const digest = await subtle.digest("SHA-256", toArrayBuffer(data));
      return new Uint8Array(digest);
    },
    async signEd25519(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
      const sig = await subtle.sign("Ed25519", privateKey, toArrayBuffer(data));
      return new Uint8Array(sig);
    },
    async verifyEd25519(
      publicKey: CryptoKey,
      signature: Uint8Array,
      data: Uint8Array,
    ): Promise<boolean> {
      return subtle.verify(
        "Ed25519",
        publicKey,
        toArrayBuffer(signature),
        toArrayBuffer(data),
      );
    },
    async verifyEcdsaP256(
      publicKey: CryptoKey,
      signatureP1363: Uint8Array,
      data: Uint8Array,
    ): Promise<boolean> {
      return subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        publicKey,
        toArrayBuffer(signatureP1363),
        toArrayBuffer(data),
      );
    },
    async importEd25519PublicKey(
      key: Uint8Array | Ed25519PublicKeyJwk,
    ): Promise<CryptoKey> {
      if (key instanceof Uint8Array) {
        if (key.byteLength === 32) {
          return subtle.importKey("raw", toArrayBuffer(key), "Ed25519", true, [
            "verify",
          ]);
        }
        return subtle.importKey("spki", toArrayBuffer(key), "Ed25519", true, [
          "verify",
        ]);
      }
      return subtle.importKey(
        "jwk",
        { kty: key.kty, crv: key.crv, x: key.x },
        "Ed25519",
        true,
        ["verify"],
      );
    },
    async importEcdsaP256PublicKey(
      key: Uint8Array | EcdsaP256PublicKeyJwk,
    ): Promise<CryptoKey> {
      const algo = { name: "ECDSA", namedCurve: "P-256" } as const;
      if (key instanceof Uint8Array) {
        if (key.byteLength === 65 && key[0] === 0x04) {
          return subtle.importKey("raw", toArrayBuffer(key), algo, true, [
            "verify",
          ]);
        }
        return subtle.importKey("spki", toArrayBuffer(key), algo, true, [
          "verify",
        ]);
      }
      return subtle.importKey(
        "jwk",
        { kty: key.kty, crv: key.crv, x: key.x, y: key.y },
        algo,
        true,
        ["verify"],
      );
    },
  };
}

export function createNoopEventEmitter(): EventEmitterPort {
  return {
    emit() {},
  };
}

export function createMemoryEventEmitter(): EventEmitterPort & {
  readonly events: BedstoneEvent[];
} {
  const events: BedstoneEvent[] = [];
  return {
    events,
    emit(event: BedstoneEvent) {
      events.push(event);
    },
  };
}

export function createDefaultPorts(
  overrides?: Partial<BedstonePorts>,
): BedstonePorts {
  return {
    clock: overrides?.clock ?? createSystemClock(),
    blobs: overrides?.blobs ?? createMemoryBlobStore(),
    crypto: overrides?.crypto ?? createWebCryptoPort(),
    events: overrides?.events ?? createNoopEventEmitter(),
  };
}
