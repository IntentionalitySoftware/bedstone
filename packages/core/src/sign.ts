import { digestSigned } from "./encoding.js";
import { err, invalid, ok, type Result } from "./errors.js";
import type { Signer } from "./keys.js";
import type { SignatureEntry, SignerRef } from "./types.js";

export interface Signed<T> {
  readonly digest: string;
  readonly artifact: T;
}

/**
 * Signs an artifact or a checkpoint. `signers[i]` makes the signature of `unsigned.signers[i]`, so
 * the list of signers must be final before anyone signs (§3.3). Nothing is validated here: use
 * `decodeArtifact` or `verifyCandidate` for that.
 */
export async function signManifest<T extends { readonly signers: readonly SignerRef[] }>(
  unsigned: T,
  signers: readonly Signer[],
): Promise<Result<Signed<T & { readonly signatures: readonly SignatureEntry[] }>>> {
  if (signers.length !== unsigned.signers.length) {
    return err(invalid("There is not exactly one signer for each entry of signers", "signers"));
  }
  const digest = await digestSigned(unsigned);
  if (!digest.ok) return digest;
  const signatures: SignatureEntry[] = [];
  for (const sign of signers) {
    const signature = await sign(digest.value);
    if (!signature.ok) return signature;
    signatures.push(signature.value);
  }
  return ok({ digest: digest.value, artifact: { ...unsigned, signatures } });
}
