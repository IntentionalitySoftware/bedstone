import { resolve } from "node:path";
import { ARTIFACT_KINDS, digestSigned, ok, webauthnChallenge, type Artifact, type SignatureEntry, type Unsigned } from "@bedstone/core";
import { command } from "../args.js";
import type { Context } from "../context.js";
import { readJsonInput, writeFileAtomic } from "../files.js";
import { renderValue } from "../repo.js";
import { fail, type CliResult } from "../result.js";
import { append, loadKeys, openForWrite } from "../write.js";

/** One signature over a draft, made wherever its key is. */
interface SignatureFile {
  readonly keyId: string;
  readonly digest: string;
  readonly signature: SignatureEntry;
}

interface ReadDraft {
  readonly digest: string;
  readonly manifest: Unsigned<Artifact> & { readonly signatures?: readonly SignatureEntry[] };
}

/** Reads a draft, or a signed artifact. The digest is always computed here and never taken from the file. */
async function readDraft({ io }: Context, path: string): Promise<CliResult<ReadDraft>> {
  const file = await readJsonInput(io, path, "draft");
  if (!file.ok) return file;
  const manifest = ("manifest" in file.value ? file.value["manifest"] : file.value) as unknown as ReadDraft["manifest"];
  if (manifest === null || typeof manifest !== "object" || !Array.isArray(manifest.signers)) return fail(`"${path}" holds no artifact`);
  const digest = await digestSigned(manifest);
  if (!digest.ok) return digest;
  if (manifest.version !== "0.3" || !(ARTIFACT_KINDS as readonly unknown[]).includes(manifest.kind)) return fail(`"${path}" holds no Bedstone v0.3 artifact`);
  const challenge = webauthnChallenge(digest.value);
  if (!challenge.ok) return challenge;
  const mismatch = (claimed: unknown, actual: string): CliResult<never> => ({
    ok: false,
    error: { code: "DigestMismatch", message: "The draft does not match its digest", expected: String(claimed), actual },
  });
  // Without its digest a changed draft could not be told from the one that was prepared.
  if ("manifest" in file.value) {
    const { digest: claimed, webauthnChallenge: claimedChallenge } = file.value;
    if (claimed === undefined) return fail(`The draft "${path}" does not state its digest`);
    if (claimed !== digest.value) return mismatch(claimed, digest.value);
    if (claimedChallenge !== undefined && claimedChallenge !== challenge.value.base64url) return mismatch(claimedChallenge, challenge.value.base64url);
  } else if (file.value["digest"] !== undefined) {
    return fail(`"${path}" holds no artifact`);
  }
  return ok({ digest: digest.value, manifest });
}

/** What someone is about to sign: enough to compare with what they meant to, before the signature exists. */
function describeDraft({ digest, manifest }: ReadDraft): readonly string[] {
  const { signatures: _, tree, treeDelta, entries, policy, ...rest } = manifest as unknown as Readonly<Record<string, unknown>>;
  const count = (name: string, value: unknown): Readonly<Record<string, string>> =>
    typeof value === "object" && value !== null ? { [name]: `${Object.keys(value).length}` } : {};
  const delta = (treeDelta ?? {}) as Readonly<Record<string, unknown>>;
  const about = {
    digest,
    ...rest,
    ...count("files in the tree", tree),
    ...count("files set", delta["set"]),
    ...count("files removed", delta["remove"]),
    ...count("log entries", entries),
    ...(policy !== undefined ? { policy } : {}),
  };
  return [`About to sign this ${manifest.kind}:`, ...renderValue(about, "  ")];
}

export const sign = command({
  summary: "Sign a draft that --prepare wrote, as one of its signers",
  usage: "sign <draft> --key <id|file> [--expect-digest <digest>] [--out <file>]",
  options: { key: "text", out: "text", "expect-digest": "text" },
  async run(context, values, [path, ...rest]) {
    if (path === undefined || rest.length > 0) return fail("Name one draft: sign <draft>");
    if (values.key === undefined) return fail("Name the signing key with --key <id|file>");
    const draft = await readDraft(context, path);
    if (!draft.ok) return draft;
    const { digest, manifest } = draft.value;
    const { "expect-digest": expected } = values;
    if (expected !== undefined && expected !== digest) {
      return { ok: false, error: { code: "DigestMismatch", message: "This is not the expected draft", expected, actual: digest } };
    }
    const { expectedId } = context.globals;
    const repoId = "repoId" in manifest ? manifest.repoId : `bedstone:${digest}`;
    if (expectedId !== undefined && expectedId !== repoId) {
      return { ok: false, error: { code: "DigestMismatch", message: "The draft is for another repository", expected: expectedId, actual: repoId } };
    }
    for (const line of describeDraft(draft.value)) context.warn(line);
    const keys = await loadKeys(context, [values.key]);
    if (!keys.ok) return keys;
    const [key] = keys.value;
    if (!manifest.signers.some(({ keyId }) => keyId === key!.id)) return fail(`"${key!.id}" is not one of the signers of this draft`);
    const signature = await key!.sign(digest);
    if (!signature.ok) return signature;
    const value: SignatureFile = { keyId: key!.id, digest, signature: signature.value };
    if (values.out !== undefined) {
      const written = await writeFileAtomic(resolve(context.io.cwd, values.out), `${JSON.stringify(value, null, 2)}\n`, { label: "signature" });
      if (!written.ok) return written;
    }
    return ok({ value, lines: [`Signed ${manifest.kind} ${digest} as ${key!.id}`, ...(values.out !== undefined ? [`  signature: ${values.out}`] : [])] });
  },
});

export const submit = command({
  summary: "Append a draft once every signer has signed it",
  usage: "submit <draft> [--signature-file <file>]... [--key <id|file>]...",
  options: { "signature-file": "list", key: "list" },
  async run(context, values, [path, ...rest]) {
    if (path === undefined || rest.length > 0) return fail("Name one draft: submit <draft>");
    const draft = await readDraft(context, path);
    if (!draft.ok) return draft;
    const { digest, manifest } = draft.value;
    const signatures = new Map<string, SignatureEntry>();
    const signerIds = manifest.signers.map(({ keyId }) => keyId);
    manifest.signatures?.forEach((signature, index) => signatures.set(signerIds[index] ?? "", signature));
    for (const file of values["signature-file"]) {
      const read = await readJsonInput(context.io, file, "signature");
      if (!read.ok) return read;
      const { keyId, digest: signed, signature } = read.value as unknown as SignatureFile;
      if (signed !== undefined && signed !== digest) return fail(`The signature "${file}" is over another artifact`);
      if (!signerIds.includes(keyId) || typeof signature !== "object") return fail(`The signature "${file}" is not by a signer of this draft`);
      signatures.set(keyId, signature);
    }
    const keys = await loadKeys(context, values.key);
    if (!keys.ok) return keys;
    for (const key of keys.value) {
      if (!signerIds.includes(key.id)) return fail(`"${key.id}" is not one of the signers of this draft`);
      const signature = await key.sign(digest);
      if (!signature.ok) return signature;
      signatures.set(key.id, signature.value);
    }
    const missing = signerIds.filter((id) => !signatures.has(id));
    if (missing.length > 0) return fail(`These signers have not signed: ${missing.join(", ")}`);
    const repo = await openForWrite(context);
    if (!repo.ok) return repo;
    const { signatures: _, ...unsigned } = manifest;
    const artifact = { ...unsigned, signatures: signerIds.map((id) => signatures.get(id)!) } as Artifact;
    return append(context, repo.value, artifact, new Map());
  },
});
