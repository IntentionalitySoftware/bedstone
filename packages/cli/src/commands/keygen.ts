import { join, resolve } from "node:path";
import { keyFingerprint, keyProfile, ok } from "@bedstone/core";
import { command } from "../args.js";
import { chooseKey, generateKeyFile, keyFileName, materialOf, saveKeyFile, type KeyFile } from "../keys.js";
import { fail, type CliResult } from "../result.js";
import { standardsGuidance, type StandardsGuidance } from "../standards.js";
import { ensureStoreDirectories, storePaths } from "../store.js";

/** The options that choose what kind of key to generate. */
export const KEY_CHOICE = { type: "text", "hybrid-with": "text", companion: "text" } as const;
export const KEY_CHOICE_USAGE = "[--type <type>] [--hybrid-with <classical type>]";

/** What a command says about a key it created: everything except the private half. */
export interface KeySummary {
  readonly keyId: string;
  readonly profile: string;
  readonly keyFingerprint: string;
  readonly publicKey: string;
  readonly companion?: { readonly type: string; readonly publicKey: string };
  readonly keyFile: string;
  readonly guidance: StandardsGuidance;
}

export async function summarizeKey(file: KeyFile, path: string, nowMs: number): Promise<CliResult<KeySummary>> {
  const material = materialOf(file);
  const fingerprint = await keyFingerprint(material);
  if (!fingerprint.ok) return fingerprint;
  const profile = keyProfile(material);
  return ok({
    keyId: file.id,
    profile,
    keyFingerprint: fingerprint.value,
    publicKey: material.publicKey,
    ...(material.companion ? { companion: material.companion } : {}),
    keyFile: path,
    guidance: standardsGuidance(profile, nowMs),
  });
}

export function renderKey({ keyId, profile, keyFingerprint: fingerprint, keyFile, guidance }: KeySummary): readonly string[] {
  return [
    `Created key ${keyId} (${profile})`,
    `  keyFingerprint: ${fingerprint}`,
    `  keyFile: ${keyFile}`,
    `  standards: ${guidance.status}. ${guidance.schedule}.`,
    `  guidance: ${guidance.guidance} (${guidance.revision})`,
  ];
}

export const keygen = command({
  summary: "Create a signing key (ML-DSA-65 unless --type says otherwise)",
  usage: `keygen [<id>] ${KEY_CHOICE_USAGE} [--out <file>] [--force]`,
  options: { ...KEY_CHOICE, "key-id": "text", out: "text", force: "flag" },
  async run({ io, globals }, values, [positional, ...rest]) {
    if (rest.length > 0) return fail("keygen takes one key ID");
    const id = values["key-id"] ?? positional;
    if (id === undefined) return fail("Name the key: keygen <id>");
    const choice = chooseKey(values.type, values["hybrid-with"], values.companion);
    const file = choice.ok ? await generateKeyFile(id, choice.value) : choice;
    if (!file.ok) return file;
    const paths = storePaths(globals.dir);
    if (values.out === undefined) {
      const ready = await ensureStoreDirectories(paths);
      if (!ready.ok) return ready;
    }
    const path = values.out !== undefined ? resolve(io.cwd, values.out) : join(paths.keys, keyFileName(id));
    const saved = await saveKeyFile(path, file.value, values.force);
    if (!saved.ok) return saved;
    const summary = await summarizeKey(file.value, saved.value, io.now());
    return summary.ok ? ok({ value: summary.value, lines: renderKey(summary.value) }) : summary;
  },
});
