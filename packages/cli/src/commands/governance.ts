import { join, resolve } from "node:path";
import { explainArtifact, keyProfile, ok, type DelegatableKind, type DelegationDetails } from "@bedstone/core";
import { command, readPairs } from "../args.js";
import { chooseKey, generateKeyFile, keyFileName, materialOf, readKeyFile, readPublicKey, withSavedKey, type KeyFile } from "../keys.js";
import { openRepo, renderValue, resolveDigests } from "../repo.js";
import { fail } from "../result.js";
import { ensureStoreDirectories, storePaths } from "../store.js";
import { SIGNING, SIGNING_USAGE, commonMembers, openForWrite, write, type ArtifactDraft } from "../write.js";
import { KEY_CHOICE, KEY_CHOICE_USAGE } from "./keygen.js";

const DEFAULT_DELEGATION_TTL_MS = 3_600_000;

export const revoke = command({
  summary: "Revoke keys or delegations for good",
  usage: `revoke [--key-ids <id>,...] [--delegations <digest>,...] [--reason <text>] ${SIGNING_USAGE}`,
  options: { ...SIGNING, "key-ids": "csv", delegations: "csv", reason: "text" },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("revoke takes no arguments: pass --key-ids or --delegations");
    const keyIds = values["key-ids"];
    if (keyIds === undefined && values.delegations === undefined) return fail("Name what to revoke with --key-ids or --delegations");
    const opened = await openForWrite(context);
    if (!opened.ok) return opened;
    const repo = opened.value;
    const delegations = await resolveDigests({ repo }, values.delegations ?? []);
    if (!delegations.ok) return delegations;
    const targets = {
      ...(keyIds ? { keyIds } : {}),
      ...(delegations.value.length > 0 ? { delegations: delegations.value } : {}),
    };
    const draft: ArtifactDraft = {
      ...commonMembers(context, repo, values["signed-at"]),
      kind: "revocation",
      ...targets,
      ...(values.reason !== undefined ? { reason: values.reason } : {}),
    };
    return write(context, repo, values, draft, undefined, targets);
  },
});

export const delegateIssue = command({
  summary: "Give a key a bounded, expiring right to stage or record",
  usage: `delegate issue --delegate-id <id> [--delegate-key <file|json> | --generate ${KEY_CHOICE_USAGE} [--out <file>]]
       --kinds stage,record [--refs <name>,...] [--targets <digest>,...] [--path-prefixes <prefix>,...]
       [--topics <topic>,...] [--max-stage-ttl-ms <ms>] [--not-before <ms>] [--ttl-ms <ms> | --expires-at <ms>]
       [--claim <name>=<value>]... ${SIGNING_USAGE}`,
  options: {
    ...SIGNING,
    ...KEY_CHOICE,
    "delegate-id": "text",
    "delegate-key": "text",
    generate: "flag",
    out: "text",
    kinds: "csv",
    refs: "csv",
    targets: "csv",
    "path-prefixes": "csv",
    topics: "csv",
    "max-stage-ttl-ms": "integer",
    "not-before": "integer",
    "ttl-ms": "integer",
    "expires-at": "integer",
    claim: "list",
  },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("delegate issue takes no arguments, only options");
    const { io, globals } = context;
    const claims = readPairs(values.claim, "claim");
    if (!claims.ok) return claims;
    const delegateKeyId = values["delegate-id"];
    if (delegateKeyId === undefined) return fail("Name the delegate with --delegate-id");
    if (values["ttl-ms"] !== undefined && values["expires-at"] !== undefined) return fail("--ttl-ms and --expires-at exclude each other");
    if (values.generate && values["delegate-key"] !== undefined) return fail("--generate and --delegate-key exclude each other");
    const opened = await openForWrite(context);
    if (!opened.ok) return opened;
    const repo = opened.value;
    const targetDigests = await resolveDigests({ repo }, values.targets ?? []);
    if (!targetDigests.ok) return targetDigests;

    const paths = storePaths(globals.dir);
    let generated: KeyFile | undefined;
    let material;
    if (values.generate) {
      const choice = chooseKey(values.type, values["hybrid-with"], values.companion);
      const file = choice.ok ? await generateKeyFile(delegateKeyId, choice.value) : choice;
      if (!file.ok) return file;
      generated = file.value;
      material = materialOf(file.value);
    } else if (values["delegate-key"] !== undefined) {
      const key = await readPublicKey(io, values["delegate-key"]);
      if (!key.ok) return key;
      const { credentialId: _, ...rest } = key.value;
      material = rest;
    } else {
      const file = await readKeyFile(delegateKeyId, paths.keys, context);
      if (!file.ok) return file;
      material = materialOf(file.value);
    }

    const members = commonMembers(context, repo, values["signed-at"]);
    const notBefore = values["not-before"] ?? members.signedAt;
    const expiresAt = values["expires-at"] ?? notBefore + (values["ttl-ms"] ?? DEFAULT_DELEGATION_TTL_MS);
    const delegateKey = material;
    const draft = ([issuerKeyId]: readonly string[]): ArtifactDraft => ({
      ...members,
      kind: "delegation",
      issuerKeyId: issuerKeyId!,
      delegateKeyId,
      delegateKey,
      allowedKinds: (values.kinds ?? ["stage"]) as readonly DelegatableKind[],
      ...(values.refs ? { allowedRefs: values.refs } : {}),
      ...(targetDigests.value.length > 0 ? { targetDigests: targetDigests.value } : {}),
      ...(values["path-prefixes"] ? { allowedPathPrefixes: values["path-prefixes"] } : {}),
      ...(values.topics ? { allowedTopics: values.topics } : {}),
      ...(values["max-stage-ttl-ms"] !== undefined ? { maxStageTtlMs: values["max-stage-ttl-ms"] } : {}),
      notBefore,
      expiresAt,
      ...(claims.value ? { claims: claims.value } : {}),
    });
    const summary = { delegateKeyId, delegateProfile: keyProfile(delegateKey), notBefore, expiresAt };
    if (!generated) return write(context, repo, values, draft, undefined, summary);
    const ready = values.out === undefined ? await ensureStoreDirectories(paths) : ok(undefined);
    if (!ready.ok) return ready;
    const keyFile = values.out !== undefined ? resolve(io.cwd, values.out) : join(paths.keys, keyFileName(delegateKeyId));
    return withSavedKey(keyFile, generated, () => write(context, repo, values, draft, undefined, { ...summary, keyFile }));
  },
});

export const delegateList = command({
  summary: "List the delegations in the log with their standing",
  usage: "delegate list [--issuer <id>] [--status active|inactive|expired|revoked] [--as-of-ms <ms>]",
  options: { issuer: "text", status: "text", "as-of-ms": "integer" },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("delegate list takes no arguments, only options");
    const opened = await openRepo(context);
    if (!opened.ok) return opened;
    const { state, source } = opened.value;
    const asOfMs = values["as-of-ms"] ?? context.io.now();
    const delegations: object[] = [];
    for (const { digest, artifact } of state.log) {
      if (artifact.kind !== "delegation") continue;
      if (values.issuer !== undefined && artifact.issuerKeyId !== values.issuer) continue;
      const explained = await explainArtifact({ state, subject: { digest }, asOfMs, source });
      if (!explained.ok) return explained;
      const { status, subject, details } = explained.value;
      if (values.status !== undefined && status !== values.status) continue;
      delegations.push({ digest, seq: subject.seq, status, ...(details as DelegationDetails) });
    }
    return ok({ value: { asOfMs, delegations }, lines: renderValue(delegations) });
  },
});

export const delegateRevoke = command({
  summary: "Revoke delegations: an issuer can always withdraw its own",
  usage: `delegate revoke <digest>... [--reason <text>] ${SIGNING_USAGE}`,
  options: { ...SIGNING, reason: "text" },
  async run(context, values, positionals) {
    if (positionals.length === 0) return fail("Name the delegations to revoke");
    return revoke.run(context, { ...values, delegations: positionals } as never, []);
  },
});
