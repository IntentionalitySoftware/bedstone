import { resolve } from "node:path";
import { digestSigned, ok, type Artifact, type SignatureEntry, type Unsigned } from "@bedstone/core";
import { command } from "../args.js";
import type { Context } from "../context.js";
import { readJsonInput, writeFileAtomic } from "../files.js";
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
  const claimed = file.value["digest"];
  return claimed === undefined || claimed === digest.value
    ? ok({ digest: digest.value, manifest })
    : { ok: false, error: { code: "DigestMismatch", message: "The draft does not match its digest", expected: String(claimed), actual: digest.value } };
}

export const sign = command({
  summary: "Sign a draft that --prepare wrote, as one of its signers",
  usage: "sign <draft> --key <id|file> [--out <file>]",
  options: { key: "text", out: "text" },
  async run(context, values, [path, ...rest]) {
    if (path === undefined || rest.length > 0) return fail("Name one draft: sign <draft>");
    if (values.key === undefined) return fail("Name the signing key with --key <id|file>");
    const draft = await readDraft(context, path);
    if (!draft.ok) return draft;
    const keys = await loadKeys(context, [values.key]);
    if (!keys.ok) return keys;
    const [key] = keys.value;
    const { digest, manifest } = draft.value;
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
