import { lstat } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  computeTreeDigest,
  err,
  FORMAT_VERSION,
  ok,
  signArtifactEd25519,
  type BedstoneError,
  type InceptionArtifact,
  type InceptionManifestUnsigned,
  type Policy,
  type Result,
} from "@bedstone/core";
import type { CliIo } from "../io.js";
import {
  createLocalEd25519Key,
  loadLocalEd25519Key,
  sanitizeKeyFileName,
  saveLocalEd25519Key,
  type LoadedEd25519Key,
} from "../keys.js";
import { getStorePaths, initializeLocalStore } from "../store.js";
import { scanDirectoryTree } from "../tree.js";
import {
  mergeGlobalOptions,
  parseCommaOrRepeatList,
  parseCommandArgs,
  parseIntFlag,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

export async function runInitCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    "rp-id": { type: "string" },
    "allowed-origin": { type: "string", multiple: true },
    "key-id": { type: "string" },
    key: { type: "string" },
    jwk: { type: "boolean" },
    quorum: { type: "string" },
    "distinct-from-author": { type: "boolean" },
    "initial-dir": { type: "string" },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;

  const { values } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);
  if (globals.remote) {
    return err({
      code: "InvalidManifest",
      message: "bedstone init creates a local repository and does not accept --remote",
    });
  }

  const rpId =
    typeof values["rp-id"] === "string" && values["rp-id"].length > 0
      ? values["rp-id"]
      : "bedstone.local";
  const keyId =
    typeof values["key-id"] === "string" && values["key-id"].length > 0
      ? values["key-id"]
      : "founder";

  const quorumRes = parseIntFlag(values["quorum"], "quorum", 1);
  if (!quorumRes.ok) return quorumRes;
  const quorumK = quorumRes.value ?? 1;

  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;
  const signedAt = signedAtRes.value ?? io.now();

  const rawAllowedOrigins = parseCommaOrRepeatList(values["allowed-origin"]);
  const allowedOrigins =
    rawAllowedOrigins.length > 0 ? rawAllowedOrigins : [`https://${rpId}`];

  const paths = getStorePaths(globals.dir);

  const rejectSymlinkPath = async (
    targetPath: string,
  ): Promise<Result<void, BedstoneError>> => {
    try {
      const info = await lstat(targetPath);
      if (info.isSymbolicLink()) {
        return err({
          code: "InvalidManifest",
          message: `Refusing to initialize repository through symlink "${targetPath}"`,
        });
      }
    } catch (e) {
      const code = (e as NodeJS.ErrnoException | null)?.code;
      if (code !== "ENOENT") {
        return err({
          code: "InvalidManifest",
          message: `Unable to inspect path "${targetPath}": ${e instanceof Error ? e.message : String(e)}`,
        });
      }
    }
    return ok(undefined);
  };

  for (const dirOrFile of [
    paths.bedstoneDir,
    paths.keysDir,
    paths.blobsDir,
    paths.artifactsPath,
    paths.configPath,
  ]) {
    const check = await rejectSymlinkPath(dirOrFile);
    if (!check.ok) return check;
  }

  let foundingKey: LoadedEd25519Key;
  let generatedKeyFile: { path: string; file: Parameters<typeof saveLocalEd25519Key>[1] } | null =
    null;

  if (typeof values["key"] === "string") {
    const loaded = await loadLocalEd25519Key(values["key"], null, io.cwd);
    if (!loaded.ok) return loaded;
    foundingKey = loaded.value;
  } else {
    const created = await createLocalEd25519Key(keyId);
    if (!created.ok) return created;
    foundingKey = created.value.key;
    generatedKeyFile = {
      path: join(paths.keysDir, sanitizeKeyFileName(foundingKey.id)),
      file: created.value.file,
    };
    const keyPathCheck = await rejectSymlinkPath(generatedKeyFile.path);
    if (!keyPathCheck.ok) return keyPathCheck;
  }

  let initialTree: InceptionManifestUnsigned["initial_tree"] | undefined;
  let treeDigest: string | undefined;
  let blobs: ReadonlyMap<string, Uint8Array> = new Map();

  if (typeof values["initial-dir"] === "string") {
    const scanned = await scanDirectoryTree(
      resolve(io.cwd, values["initial-dir"]),
    );
    if (!scanned.ok) return scanned;
    initialTree = scanned.value.tree;
    blobs = scanned.value.blobs;
    const td = await computeTreeDigest(initialTree);
    if (!td.ok) return td;
    treeDigest = td.value;
  }

  const foundingPublicKey =
    values["jwk"] === true
      ? foundingKey.publicKeyJwk
      : foundingKey.publicKeyBase64Url;

  const policy: Policy = {
    signers: {
      [foundingKey.id]: {
        id: foundingKey.id,
        algorithm: "ed25519",
        public_key: foundingPublicKey,
        roles: ["promoter", "steward", "contributor", "observer", "approver"],
      },
    },
    promotionQuorum: {
      k: quorumK,
      ...(values["distinct-from-author"] === true
        ? { distinctFromAuthor: true }
        : {}),
    },
  };

  const unsigned: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: signedAt,
    rp_id: rpId,
    allowed_origins: allowedOrigins,
    policy,
    ...(initialTree !== undefined ? { initial_tree: initialTree } : {}),
    ...(treeDigest !== undefined ? { tree_digest: treeDigest } : {}),
  };

  const sigRes = await signArtifactEd25519(
    foundingKey.privateKey,
    foundingKey.id,
    unsigned,
  );
  if (!sigRes.ok) return sigRes;

  const inception: InceptionArtifact = {
    ...unsigned,
    signatures: [sigRes.value],
  };

  const initRes = await initializeLocalStore(
    globals.dir,
    inception,
    blobs,
    foundingKey.id,
  );
  if (!initRes.ok) return initRes;

  let savedKeyPath = foundingKey.path;
  if (generatedKeyFile) {
    const saved = await saveLocalEd25519Key(
      generatedKeyFile.path,
      generatedKeyFile.file,
      { force: true },
    );
    if (!saved.ok) return saved;
    savedKeyPath = saved.value;
  }

  const state = initRes.value.state;
  const data = {
    bedstoneId: state.bedstoneId,
    inceptionDigest: state.inceptionDigest,
    rpId: state.rpId,
    allowedOrigins: state.allowedOrigins,
    activePolicyDigest: state.activePolicyDigest,
    dir: initRes.value.paths.repoDir,
    keyId: foundingKey.id,
    publicKey: foundingPublicKey,
    ...(savedKeyPath ? { keyPath: savedKeyPath } : {}),
    refs: state.refs,
  };

  const human = [
    `Initialized Bedstone repository ${state.bedstoneId}`,
    `  dir:             ${initRes.value.paths.repoDir}`,
    `  rp_id:           ${state.rpId}`,
    `  allowed_origins: ${state.allowedOrigins.join(", ")}`,
    `  key_id:          ${foundingKey.id}`,
    `  publicKey:       ${typeof foundingPublicKey === "string" ? foundingPublicKey : JSON.stringify(foundingPublicKey)}`,
    ...(savedKeyPath ? [`  key_path:        ${savedKeyPath}`] : []),
    `  main:            ${state.refs["main"]}`,
  ].join("\n");

  return ok({ data, human });
}
