import { join, resolve } from "node:path";
import {
  appendArtifact,
  digestJson,
  ok,
  signManifest,
  verifyCandidate,
  type Artifact,
  type InceptionArtifact,
  type Policy,
  type Role,
  type Unsigned,
} from "@bedstone/core";
import { command, readPairs } from "../args.js";
import { chooseKey, generateKeyFile, keyFileName, loadSigningKey, readKeyFile, saveKeyFile } from "../keys.js";
import { ALLOW_PRIVATE_KEYS } from "../private-keys.js";
import { openHost } from "../repo.js";
import { fail } from "../result.js";
import { LOCK_LOST, blobsOf, ensureStoreDirectories, newLogId, openStore, saveBlobs, storePaths, withStoreLock, writeConfig, writeStore } from "../store.js";
import { scanDirectory } from "../tree.js";
import { post } from "../write.js";
import { KEY_CHOICE, KEY_CHOICE_USAGE, renderKey, summarizeKey } from "./keygen.js";
import { parseRoles } from "./policy.js";

const FOUNDER_ROLES: readonly Role[] = ["promoter", "steward", "contributor", "observer", "approver"];

/** Reads `<repoId>/<digest>`, which names an artifact of another repository. */
export function splitArtifactName(text: string): readonly [repoId: string, digest: string | undefined] {
  const at = text.indexOf("/");
  return at === -1 ? [text, undefined] : [text.slice(0, at), text.slice(at + 1)];
}

export const init = command({
  summary: "Create a repository with its founding key",
  usage: `init [--rp-id <id>] [--allowed-origin <origin>]... [--key-id <id> | --key <id|file>] ${KEY_CHOICE_USAGE}
       [--initial-dir <dir>] [--quorum <k>] [--distinct-from-author] [--metadata <name>=<value>]...
       [--forked-from <repoId>/<digest> [--forked-from-fingerprint <fingerprint>]] [--signed-at <ms>]`,
  options: {
    ...KEY_CHOICE,
    "rp-id": "text",
    "allowed-origin": "csv",
    "key-id": "text",
    key: "text",
    roles: "csv",
    "initial-dir": "text",
    ...ALLOW_PRIVATE_KEYS,
    quorum: "integer",
    "distinct-from-author": "flag",
    metadata: "list",
    "forked-from": "text",
    "forked-from-fingerprint": "text",
    "signed-at": "integer",
  },
  async run(context, values, positionals) {
    const { io, globals } = context;
    if (positionals.length > 0) return fail("init takes no arguments, only options");
    if (globals.bundle !== undefined) return fail("init does not accept --bundle");
    const host = globals.remote ? openHost(context) : undefined;
    if (host && !host.ok) return host;
    const paths = storePaths(globals.dir);
    const existing = await openStore(globals.dir);
    if (!existing.ok) return existing;
    if (existing.value) return fail(`There already is a repository in "${paths.root}"`);

    const metadata = readPairs(values.metadata, "metadata");
    if (!metadata.ok) return metadata;
    const roles = values.roles ? parseRoles(values.roles) : ok(FOUNDER_ROLES);
    if (!roles.ok) return roles;
    const choice = chooseKey(values.type, values["hybrid-with"], values.companion);
    if (!choice.ok) return choice;
    const ready = await ensureStoreDirectories(paths);
    if (!ready.ok) return ready;
    const file =
      values.key !== undefined
        ? await readKeyFile(values.key, paths.keys, context)
        : await generateKeyFile(values["key-id"] ?? "founder", choice.value);
    if (!file.ok) return file;
    const key = await loadSigningKey(file.value);
    if (!key.ok) return key;

    const scanned = values["initial-dir"] !== undefined ? await scanDirectory(resolve(io.cwd, values["initial-dir"]), { allowPrivateKeys: values["allow-private-keys"] }) : undefined;
    if (scanned && !scanned.ok) return scanned;
    const { tree, blobs } = scanned?.value ?? { tree: {}, blobs: new Map<string, Uint8Array>() };
    const treeDigest = await digestJson(tree);
    if (!treeDigest.ok) return treeDigest;

    const rpId = values["rp-id"] ?? "bedstone.local";
    const policy: Policy = {
      keys: { [key.value.id]: { id: key.value.id, ...key.value.material, roles: roles.value } },
      promotionQuorum: { k: values.quorum ?? 1, ...(values["distinct-from-author"] ? { distinctFromAuthor: true } : {}) },
    };
    const [forkedRepo, forkedDigest = ""] = splitArtifactName(values["forked-from"] ?? "");
    const fingerprint = values["forked-from-fingerprint"];
    const unsigned: Unsigned<InceptionArtifact> = {
      version: "0.3",
      kind: "inception",
      signedAt: values["signed-at"] ?? io.now(),
      rpId,
      allowedOrigins: values["allowed-origin"] ?? [`https://${rpId}`],
      policy,
      tree,
      treeDigest: treeDigest.value,
      ...(metadata.value ? { metadata: metadata.value } : {}),
      ...(values["forked-from"] !== undefined
        ? {
            forkedFrom: {
              repoId: forkedRepo,
              artifactDigest: forkedDigest,
              ...(fingerprint !== undefined ? { stateFingerprint: fingerprint } : {}),
            },
          }
        : {}),
      signers: [{ keyId: key.value.id }],
    };
    const signed = await signManifest(unsigned, [key.value.sign]);
    if (!signed.ok) return signed;
    const artifact = signed.value.artifact as Artifact;
    const verified = await verifyCandidate(undefined, artifact, { nowMs: io.now(), blobs });
    if (!verified.ok) return verified;

    const { digest } = verified.value;
    const repoId = `bedstone:${digest}`;
    // Nothing is kept or sent for a repository other than the one the caller expects.
    if (globals.expectedId !== undefined && globals.expectedId !== repoId) {
      return { ok: false, error: { code: "DigestMismatch", message: "This is not the expected repository", expected: globals.expectedId, actual: repoId } };
    }
    let keyFile: string | undefined;
    if (values.key === undefined) {
      const saved = await saveKeyFile(join(paths.keys, keyFileName(key.value.id)), file.value, false);
      if (!saved.ok) return saved;
      keyFile = saved.value;
    }
    const logId = newLogId();
    if (host) {
      const uploaded = await host.value.putBlobs(blobsOf(artifact, blobs));
      const posted = uploaded.ok ? await post(host.value, "/inception", artifact, digest) : uploaded;
      if (!posted.ok) return posted;
    } else {
      const saved = await saveBlobs(paths, blobs);
      if (!saved.ok) return saved;
      const state = await appendArtifact(undefined, verified.value, 1);
      const created = await withStoreLock(paths, async (lock) => {
        const raced = await openStore(globals.dir);
        if (!raced.ok) return raced;
        if (raced.value) return fail(`There already is a repository in "${paths.root}"`);
        return (await lock.held()) ? writeStore(paths, state, { logId, lastSeq: 1, mirror: false, checkpoints: [] }) : fail(LOCK_LOST);
      });
      if (!created.ok) return created;
    }
    if (values.key === undefined || !/[/]|\.json$/.test(values.key)) {
      const configured = await writeConfig(paths, { defaultKeyId: key.value.id });
      if (!configured.ok) return configured;
    }
    const summary = keyFile !== undefined ? await summarizeKey(file.value, keyFile, io.now()) : undefined;
    if (summary && !summary.ok) return summary;
    return ok({
      value: { kind: "inception", digest, repoId, seq: 1, ...(host ? {} : { logId, store: paths.root }), ...(summary ? { key: summary.value } : {}) },
      lines: [
        `Created repository ${repoId}`,
        host ? "  Run `bedstone sync` with the same --remote to keep a local copy of the log" : `  store: ${paths.root}`,
        ...(summary ? renderKey(summary.value) : []),
      ],
    });
  },
});
