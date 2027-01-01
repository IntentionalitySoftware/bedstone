import {
  base64UrlToBytes,
  buildCheckpoint,
  canonicalizeJcs,
  createSigner,
  isInWindow,
  isKeyRevoked,
  isProfileAllowed,
  signManifest,
  utf8Encode,
  verifyCheckpoint,
  type Signer,
  type SoftwareKeyType,
} from "@bedstone/core";
import { HostConfigError } from "./resources.js";
import type { Store } from "./store.js";

/** How long to wait after a checkpoint could not be signed, for example because its key expired. */
const RETRY_MS = 60_000;

interface HeldKey {
  readonly keyId: string;
  readonly type: SoftwareKeyType;
  readonly hasCompanion: boolean;
  readonly sign: Signer;
}

const ALGORITHMS: Readonly<Record<SoftwareKeyType, { readonly name: string; readonly namedCurve?: string }>> = {
  ed25519: { name: "Ed25519" },
  "ecdsa-p256": { name: "ECDSA", namedCurve: "P-256" },
  "ecdsa-p384": { name: "ECDSA", namedCurve: "P-384" },
  "ml-dsa-65": { name: "ML-DSA-65" },
};

async function importPrivateKey(type: SoftwareKeyType, text: unknown): Promise<CryptoKey> {
  const bytes = typeof text === "string" ? base64UrlToBytes(text) : undefined;
  if (!bytes?.ok) throw new HostConfigError("A key in BEDSTONE_CHECKPOINT_KEYS is not base64url");
  return crypto.subtle.importKey("pkcs8", bytes.value, ALGORITHMS[type], false, ["sign"]);
}

/** Reads `BEDSTONE_CHECKPOINT_KEYS`. A mistake in it is reported without any part of a key. */
async function importKeys(config: string): Promise<readonly HeldKey[]> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(config);
  } catch {
    throw new HostConfigError("BEDSTONE_CHECKPOINT_KEYS is not valid JSON");
  }
  if (!Array.isArray(parsed)) throw new HostConfigError("BEDSTONE_CHECKPOINT_KEYS must be a JSON array");
  return Promise.all(
    parsed.map(async (entry: Readonly<Record<string, unknown>> | null) => {
      const { keyId, type, privateKey, companionPrivateKey } = entry ?? {};
      if (typeof keyId !== "string" || typeof type !== "string" || !Object.hasOwn(ALGORITHMS, type)) {
        throw new HostConfigError("Each key in BEDSTONE_CHECKPOINT_KEYS needs a keyId and a type");
      }
      const keyType = type as SoftwareKeyType;
      try {
        const primary = await importPrivateKey(keyType, privateKey);
        const companion =
          companionPrivateKey === undefined
            ? undefined
            : { privateKey: await importPrivateKey("ml-dsa-65", companionPrivateKey) };
        return {
          keyId,
          type: keyType,
          hasCompanion: companion !== undefined,
          sign: createSigner({ type: keyType, privateKey: primary }, companion),
        };
      } catch {
        throw new HostConfigError(`The checkpoint key ${JSON.stringify(keyId)} could not be imported`);
      }
    }),
  );
}

interface Latest {
  readonly version: number;
  readonly digest: string;
  readonly issuedAt: number;
  readonly stateFingerprint: string;
}

/** Signs checkpoints with the keys the host holds, at most one in each interval (§15.3). */
export class Checkpointer {
  private keys: Promise<readonly HeldKey[]> | undefined;
  private latest: Latest | undefined;
  private isLoaded = false;
  private retryAt = 0;

  constructor(
    private readonly config: string | undefined,
    private readonly intervalMs: number,
    private readonly maxBytes: number,
  ) {}

  private latestOf(store: Store): Latest | undefined {
    if (!this.isLoaded) {
      const [row] = store.sql
        .exec<{ version: number; digest: string; issued_at: number; fingerprint: string }>(
          `SELECT version, digest, issued_at, json_extract(json, '$.fingerprint.stateFingerprint') AS fingerprint
           FROM checkpoints ORDER BY version DESC LIMIT 1`,
        )
        .toArray();
      this.latest = row && { version: row.version, digest: row.digest, issuedAt: row.issued_at, stateFingerprint: row.fingerprint };
      this.isLoaded = true;
    }
    return this.latest;
  }

  /** When the state should be checkpointed, or undefined when it already is or the host has nothing to sign with. */
  dueAt(store: Store, stateFingerprint: string): number | undefined {
    if (!this.config || !store.activePolicy.checkpointPolicy) return undefined;
    const latest = this.latestOf(store);
    if (latest?.stateFingerprint === stateFingerprint) return undefined;
    return Math.max(latest ? latest.issuedAt + this.intervalMs : 0, this.retryAt);
  }

  /** Signs and stores a checkpoint of the state when one is due. Nothing may be appended while it runs. */
  async signIfDue(store: Store, lastSeq: number, stateFingerprint: string, nowMs: number): Promise<void> {
    const dueAt = this.dueAt(store, stateFingerprint);
    if (dueAt === undefined || dueAt > nowMs) return;
    this.retryAt = nowMs + RETRY_MS;
    this.keys ??= importKeys(this.config!);
    const held = await this.keys;
    const policy = store.activePolicy;
    const { keys, checkpointPolicy } = policy;
    const required = checkpointPolicy!.k ?? 1;
    // A checkpoint is never signed before the policy it is signed under, and a key has to be valid at that time (§15.2).
    const signedAt = Math.max(nowMs, store.entry(store.activePolicyDigest).artifact.signedAt);
    const signers = held
      .filter(({ keyId, type, hasCompanion }) => {
        const key = Object.hasOwn(keys, keyId) ? keys[keyId] : undefined;
        return (
          key?.type === type &&
          (key.companion !== undefined) === hasCompanion &&
          checkpointPolicy!.keyIds.includes(keyId) &&
          isProfileAllowed(policy, "checkpoint", key) &&
          !isKeyRevoked(store, key) &&
          isInWindow(key, signedAt)
        );
      })
      .slice(0, required);
    // A quorum that needs keys from elsewhere is not the host's to sign.
    if (signers.length < required) return;

    const previous = this.latestOf(store);
    const unsigned = buildCheckpoint(store, {
      signedAt,
      signers: signers.map(({ keyId }) => ({ keyId })),
      ...(previous ? { previous: { checkpointVersion: previous.version, checkpointDigest: previous.digest } } : {}),
    });
    if (!unsigned.ok) return this.report(unsigned.error.message);
    const signed = await signManifest(unsigned.value, signers.map(({ sign }) => sign));
    if (!signed.ok) return this.report(signed.error.message);
    const { artifact: checkpoint, digest } = signed.value;
    // A checkpoint that clients would refuse is never served.
    const verified = await verifyCheckpoint(store, checkpoint);
    if (!verified.ok) return this.report(verified.error.message);
    const text = canonicalizeJcs(checkpoint);
    if (!text.ok) return this.report(text.error.message);
    if (utf8Encode(text.value).length > this.maxBytes) return this.report("It is larger than its budget");
    const version = checkpoint.checkpointVersion;
    store.sql.exec("INSERT INTO checkpoints VALUES (?, ?, ?, ?, ?)", version, digest, lastSeq, nowMs, text.value);
    this.latest = { version, digest, issuedAt: nowMs, stateFingerprint };
    this.retryAt = 0;
  }

  private report(message: string): void {
    console.error(`Bedstone could not sign a checkpoint: ${message}`);
  }
}
