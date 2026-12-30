import { resolve } from "node:path";
import { parseArgs, type ParseArgsConfig } from "node:util";
import {
  createFixedClock,
  digestManifest,
  err,
  ok,
  signArtifactEd25519,
  signArtifactWithDelegation,
  verifyArtifact,
  type ArtifactSignature,
  type BedstoneError,
  type Result,
  type SignedArtifact,
  type UnsignedArtifact,
  type VerifiedDelegationAttribution,
} from "@bedstone/core";
import type { CliIo } from "../io.js";
import {
  loadDelegationCertFile,
  loadLocalEd25519Key,
  loadSignatureFiles,
  type LoadedEd25519Key,
} from "../keys.js";
import {
  fetchAndVerifyRemoteRepo,
  submitRemoteArtifact,
  type RemoteConfig,
} from "../remote.js";
import {
  appendVerifiedLocalArtifact,
  loadAndVerifyBundle,
  loadAndVerifyLocalRepo,
  loadAndVerifyTarget,
  readLocalConfig,
  resolveExistingStorePaths,
  type LoadedVerifiedRepo,
  type LocalStorePaths,
} from "../store.js";

export interface GlobalOptions {
  readonly json: boolean;
  readonly dir: string;
  readonly bundle?: string;
  readonly expectedBedstoneId?: string;
  readonly remote?: RemoteConfig;
}

export interface CommandSuccess {
  readonly data: Record<string, unknown>;
  readonly human: string;
  readonly rawStdout?: string;
}

export type CommandResult = Result<CommandSuccess, BedstoneError>;

export function parseCommandArgs<
  T extends NonNullable<ParseArgsConfig["options"]>,
>(
  args: readonly string[],
  options: T,
  allowPositionals = true,
): Result<
  {
    values: Record<string, string | boolean | (string | boolean)[] | undefined>;
    positionals: string[];
  },
  BedstoneError
> {
  try {
    const parsed = parseArgs({
      args: [...args],
      options: {
        json: { type: "boolean" },
        dir: { type: "string" },
        bundle: { type: "string" },
        remote: { type: "string" },
        token: { type: "string" },
        "expected-id": { type: "string" },
        help: { type: "boolean", short: "h" },
        ...options,
      },
      allowPositionals,
      strict: true,
    });
    return ok({
      values: parsed.values as Record<
        string,
        string | boolean | (string | boolean)[] | undefined
      >,
      positionals: parsed.positionals,
    });
  } catch (e) {
    return err({
      code: "InvalidManifest",
      message: e instanceof Error ? e.message : String(e),
    });
  }
}

export function mergeGlobalOptions(
  base: GlobalOptions,
  values: Record<string, string | boolean | (string | boolean)[] | undefined>,
  io: CliIo,
): GlobalOptions {
  const dirRaw = typeof values["dir"] === "string" ? values["dir"] : undefined;
  const bundleRaw =
    typeof values["bundle"] === "string" ? values["bundle"] : base.bundle;
  const remoteUrl =
    typeof values["remote"] === "string"
      ? values["remote"]
      : base.remote?.url;
  const token =
    typeof values["token"] === "string"
      ? values["token"]
      : (base.remote?.token ?? io.env["BEDSTONE_TOKEN"]);
  const expectedBedstoneId =
    typeof values["expected-id"] === "string"
      ? values["expected-id"]
      : (base.expectedBedstoneId ?? base.remote?.expectedBedstoneId);

  return {
    json: base.json || values["json"] === true,
    dir: dirRaw ? resolve(io.cwd, dirRaw) : base.dir,
    ...(bundleRaw !== undefined ? { bundle: bundleRaw } : {}),
    ...(expectedBedstoneId !== undefined ? { expectedBedstoneId } : {}),
    ...(remoteUrl !== undefined
      ? {
          remote: {
            url: remoteUrl,
            ...(token ? { token } : {}),
            ...(expectedBedstoneId !== undefined ? { expectedBedstoneId } : {}),
          },
        }
      : {}),
  };
}

export function parseIntFlag(
  val: unknown,
  flagName: string,
  min = 0,
): Result<number | undefined, BedstoneError> {
  if (val === undefined) {
    return ok(undefined);
  }
  if (typeof val !== "string" || !/^-?\d+$/.test(val)) {
    return err({
      code: "InvalidManifest",
      message: `Flag --${flagName} must be an integer, got "${String(val)}"`,
    });
  }
  const n = Number(val);
  if (!Number.isSafeInteger(n) || n < min) {
    return err({
      code: "InvalidManifest",
      message: `Flag --${flagName} must be an integer >= ${min}, got "${val}"`,
    });
  }
  return ok(n);
}

export function parseStringList(val: unknown): string[] {
  if (val === undefined) return [];
  const raw = Array.isArray(val) ? val : [val];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item === "string" && item.length > 0) {
      out.push(item);
    }
  }
  return out;
}

export function parseCommaOrRepeatList(val: unknown): string[] {
  const items = parseStringList(val);
  const out: string[] = [];
  for (const item of items) {
    for (const part of item.split(",")) {
      const trimmed = part.trim();
      if (trimmed.length > 0) {
        out.push(trimmed);
      }
    }
  }
  return out;
}

export async function loadRepoForRead(
  globals: GlobalOptions,
  io: CliIo,
  positionalTarget?: string,
): Promise<Result<LoadedVerifiedRepo, BedstoneError>> {
  const pinOpts =
    globals.expectedBedstoneId !== undefined
      ? { expectedBedstoneId: globals.expectedBedstoneId }
      : undefined;
  if (globals.remote) {
    return fetchAndVerifyRemoteRepo(globals.remote, io, pinOpts);
  }
  if (globals.bundle !== undefined) {
    return loadAndVerifyBundle(globals.bundle, io, pinOpts);
  }
  if (positionalTarget !== undefined) {
    return loadAndVerifyTarget(positionalTarget, globals.dir, io, pinOpts);
  }
  return loadAndVerifyLocalRepo(globals.dir, pinOpts);
}

export async function loadRepoForWrite(
  globals: GlobalOptions,
  io: CliIo,
): Promise<Result<LoadedVerifiedRepo, BedstoneError>> {
  const pinOpts =
    globals.expectedBedstoneId !== undefined
      ? { expectedBedstoneId: globals.expectedBedstoneId }
      : undefined;
  if (globals.bundle !== undefined) {
    return err({
      code: "InvalidManifest",
      message: "Cannot append artifacts directly to a read-only bundle file",
    });
  }
  if (globals.remote) {
    return fetchAndVerifyRemoteRepo(globals.remote, io, pinOpts);
  }
  return loadAndVerifyLocalRepo(globals.dir, pinOpts);
}

export async function resolveSigningKeys(
  keySpecs: readonly string[],
  storePaths: LocalStorePaths | null,
  dir: string,
  cwd: string,
  allowDefault: boolean,
): Promise<Result<LoadedEd25519Key[], BedstoneError>> {
  const paths = storePaths ?? (await resolveExistingStorePaths(dir));
  const keysDir = paths?.keysDir ?? null;
  let specs = [...keySpecs];

  if (specs.length === 0 && allowDefault && paths) {
    const cfg = await readLocalConfig(paths);
    if (cfg.default_key_id) {
      specs = [cfg.default_key_id];
    }
  }

  const keys: LoadedEd25519Key[] = [];
  for (const spec of specs) {
    const loaded = await loadLocalEd25519Key(spec, keysDir, cwd);
    if (!loaded.ok) {
      return loaded;
    }
    keys.push(loaded.value);
  }
  return ok(keys);
}

export async function signAndCommitArtifact(input: {
  readonly unsigned: UnsignedArtifact;
  readonly keySpecs: readonly string[];
  readonly signatureFiles?: readonly string[];
  readonly certPath?: string;
  readonly repo: LoadedVerifiedRepo;
  readonly globals: GlobalOptions;
  readonly io: CliIo;
  readonly newBlobs?: ReadonlyMap<string, Uint8Array>;
}): Promise<
  Result<
    {
      readonly digest: string;
      readonly artifact: SignedArtifact;
      readonly signers: readonly string[];
      readonly delegation?: VerifiedDelegationAttribution;
      readonly state: LoadedVerifiedRepo["state"];
    },
    BedstoneError
  >
> {
  const preSignedRes = await loadSignatureFiles(
    input.signatureFiles ?? [],
    input.io.cwd,
  );
  if (!preSignedRes.ok) {
    return preSignedRes;
  }

  const signatures: ArtifactSignature[] = [...preSignedRes.value];

  if (input.certPath !== undefined) {
    const certRes = await loadDelegationCertFile(input.certPath, input.io.cwd);
    if (!certRes.ok) {
      return certRes;
    }
    const cert = certRes.value;
    const delegateSpecs =
      input.keySpecs.length > 0 ? [input.keySpecs[0]!] : [cert.delegate_id];
    const delegateKeysRes = await resolveSigningKeys(
      delegateSpecs,
      input.repo.storePaths,
      input.globals.dir,
      input.io.cwd,
      false,
    );
    if (!delegateKeysRes.ok) {
      return err({
        code: "InvalidManifest",
        message: `Unable to load delegate signing key for "${cert.delegate_id}" (pass --key <delegate-key-path>): ${delegateKeysRes.error.message}`,
      });
    }
    const delSigRes = await signArtifactWithDelegation(
      delegateKeysRes.value[0]!.privateKey,
      cert,
      input.unsigned,
    );
    if (!delSigRes.ok) {
      return delSigRes;
    }
    signatures.push(delSigRes.value);

    // Any additional --key entries beyond the first sign directly
    if (input.keySpecs.length > 1) {
      const extraKeysRes = await resolveSigningKeys(
        input.keySpecs.slice(1),
        input.repo.storePaths,
        input.globals.dir,
        input.io.cwd,
        false,
      );
      if (!extraKeysRes.ok) {
        return extraKeysRes;
      }
      for (const key of extraKeysRes.value) {
        const sigRes = await signArtifactEd25519(
          key.privateKey,
          key.id,
          input.unsigned,
        );
        if (!sigRes.ok) {
          return sigRes;
        }
        signatures.push(sigRes.value);
      }
    }
  } else {
    const allowDefaultKey =
      input.keySpecs.length === 0 && preSignedRes.value.length === 0;
    const keysRes = await resolveSigningKeys(
      input.keySpecs,
      input.repo.storePaths,
      input.globals.dir,
      input.io.cwd,
      allowDefaultKey,
    );
    if (!keysRes.ok) {
      return keysRes;
    }

    for (const key of keysRes.value) {
      const sigRes = await signArtifactEd25519(
        key.privateKey,
        key.id,
        input.unsigned,
      );
      if (!sigRes.ok) {
        return sigRes;
      }
      signatures.push(sigRes.value);
    }
  }

  if (signatures.length === 0) {
    return err({
      code: "InvalidManifest",
      message:
        "No signing key or signature file provided (pass --key <id-or-path> or --signature-file <path>)",
    });
  }

  const signed: SignedArtifact = {
    ...input.unsigned,
    signatures,
  } as SignedArtifact;

  const digestRes = await digestManifest(
    signed as unknown as Record<string, unknown>,
  );
  if (!digestRes.ok) {
    return digestRes;
  }

  if (input.globals.remote) {
    // Verify locally first before touching the remote
    const overlayBlobs = {
      async get(sha: string) {
        const hit = input.newBlobs?.get(sha);
        if (hit !== undefined) return hit;
        return input.repo.blobStore.get(sha);
      },
      async put(sha: string, bytes: Uint8Array) {
        await input.repo.blobStore.put(sha, bytes);
      },
      async has(sha: string) {
        if (input.newBlobs?.has(sha)) return true;
        return input.repo.blobStore.has(sha);
      },
    };
    const localVerify = await verifyArtifact(
      { artifact: signed, state: input.repo.state },
      {
        mode: "live",
        enforceClockWindow: true,
        requireActivePolicyHead: true,
        verifyBlobs: true,
        ports: {
          blobs: overlayBlobs,
          clock: createFixedClock(input.io.now()),
        },
      },
    );
    if (!localVerify.ok) {
      return localVerify;
    }
    let missingBlobs: Map<string, Uint8Array> | undefined;
    if (input.newBlobs && input.newBlobs.size > 0) {
      missingBlobs = new Map<string, Uint8Array>();
      for (const [sha, bytes] of input.newBlobs.entries()) {
        if (!(await input.repo.blobStore.has(sha))) {
          missingBlobs.set(sha, bytes);
        }
      }
    }
    const remoteRes = await submitRemoteArtifact(
      input.globals.remote,
      signed,
      missingBlobs,
      input.io,
    );
    if (!remoteRes.ok) {
      return remoteRes;
    }
    return ok({
      digest: localVerify.value.entry.digest,
      artifact: signed,
      signers: localVerify.value.entry.verifiedSigners,
      ...(localVerify.value.entry.delegation !== undefined
        ? { delegation: localVerify.value.entry.delegation }
        : {}),
      state: localVerify.value.state,
    });
  }

  if (!input.repo.storePaths) {
    return err({
      code: "InvalidManifest",
      message: "Local repository store path is unavailable",
    });
  }

  const appended = await appendVerifiedLocalArtifact(
    input.repo.storePaths,
    input.repo.state,
    signed,
    input.newBlobs,
  );
  if (!appended.ok) {
    return appended;
  }

  const entry = appended.value.state.artifactByDigest[appended.value.digest]!;
  return ok({
    digest: appended.value.digest,
    artifact: signed,
    signers: entry.verifiedSigners,
    ...(entry.delegation !== undefined ? { delegation: entry.delegation } : {}),
    state: appended.value.state,
  });
}
