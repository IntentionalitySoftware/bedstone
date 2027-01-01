import {
  canonicalizeJcs,
  generateKeyPair,
  sha256Hex,
  signMessage,
  verifyBundle,
  verifySignature,
  type Result,
  type SoftwareKeyType,
} from "../../packages/core/dist/index.js";

export interface CoreBenchInput {
  /** A valid bundle. */
  readonly bundle: string;
  /** How long to repeat each operation. */
  readonly batchMs: number;
}

/** Milliseconds for one operation, by its name. */
export type CoreBenchResult = Readonly<Record<string, number>>;

const KEY_TYPES: readonly SoftwareKeyType[] = ["ml-dsa-65", "ecdsa-p384", "ecdsa-p256", "ed25519"];

function must<T>(result: Result<T>): T {
  if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message}`);
  return result.value;
}

/** Runs in Node, in Bun, and in workerd. */
export async function runCoreBench({ bundle, batchMs }: CoreBenchInput): Promise<CoreBenchResult> {
  const results: Record<string, number> = {};
  async function measure(name: string, operation: () => unknown): Promise<void> {
    for (let i = 0; i < 5; i++) await operation();
    // The clock of workerd may stand still while code runs, so one reading covers many operations.
    let [done, elapsed] = [0, 0];
    for (let batch = 1; elapsed < batchMs && batch < 2 ** 20; batch *= 2) {
      const start = performance.now();
      for (let i = 0; i < batch; i++) await operation();
      [done, elapsed] = [batch, performance.now() - start];
    }
    results[name] = elapsed / done;
  }

  const message = new Uint8Array(77).fill(7);
  for (const keyType of KEY_TYPES) {
    const { publicKey, privateKey } = must(await generateKeyPair(keyType));
    const signature = must(await signMessage(keyType, privateKey, message));
    await measure(`sign ${keyType}`, () => signMessage(keyType, privateKey, message));
    await measure(`verify ${keyType}`, () => verifySignature({ keyType, publicKey, signature, message }));
  }
  const record = JSON.parse(bundle.split("\n")[1]!) as unknown;
  const bytes = new TextEncoder().encode(bundle);
  await measure("canonicalize one artifact", () => canonicalizeJcs(record));
  await measure(`hash ${bytes.length} bytes`, () => sha256Hex(bytes));
  await measure("verify a bundle", async () => must(await verifyBundle(bytes, { verifyBlobs: true })));
  return results;
}
