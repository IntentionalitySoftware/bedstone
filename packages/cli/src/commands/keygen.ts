import { join, resolve } from "node:path";
import { err, ok } from "@bedstone/core";
import type { CliIo } from "../io.js";
import {
  createLocalEd25519Key,
  sanitizeKeyFileName,
  saveLocalEd25519Key,
} from "../keys.js";
import { resolveExistingStorePaths } from "../store.js";
import {
  mergeGlobalOptions,
  parseCommandArgs,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

export async function runKeygenCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    "key-id": { type: "string" },
    out: { type: "string", short: "o" },
    force: { type: "boolean" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);
  const keyId =
    typeof values["key-id"] === "string" ? values["key-id"] : positionals[0];
  if (!keyId) {
    return err({
      code: "InvalidManifest",
      message: "bedstone keygen requires --key-id <id> or positional <id>",
    });
  }

  const created = await createLocalEd25519Key(keyId);
  if (!created.ok) return created;

  let outPath: string;
  if (typeof values["out"] === "string") {
    outPath = resolve(io.cwd, values["out"]);
  } else {
    const existingStore = await resolveExistingStorePaths(globals.dir);
    if (existingStore) {
      outPath = join(existingStore.keysDir, sanitizeKeyFileName(keyId));
    } else {
      outPath = resolve(io.cwd, sanitizeKeyFileName(keyId));
    }
  }

  const saved = await saveLocalEd25519Key(outPath, created.value.file, {
    force: values["force"] === true,
  });
  if (!saved.ok) return saved;

  const data = {
    keyId: created.value.key.id,
    algorithm: "ed25519",
    publicKey: created.value.key.publicKeyBase64Url,
    publicKeyJwk: created.value.key.publicKeyJwk,
    keyPath: saved.value,
  };

  const human = [
    `Generated Ed25519 key "${data.keyId}"`,
    `  public_key: ${data.publicKey}`,
    `  key_path:   ${data.keyPath}`,
  ].join("\n");

  return ok({ data, human });
}
