import { join } from "node:path";
import {
  ARTIFACT_KINDS,
  KEY_PROFILES,
  OPERATIONAL_KINDS,
  ROLES,
  keyProfile,
  ok,
  policyMatchesSource,
  type ApprovalGate,
  type KeyEntry,
  type Policy,
  type PolicySourceMatch,
  type RefMode,
  type Role,
} from "@bedstone/core";
import { command, splitPair, type OptionSpec, type Values } from "../args.js";
import type { Context } from "../context.js";
import { readJsonInput } from "../files.js";
import { chooseKey, generateKeyFile, keyFileName, materialOf, readKeyFile, readPublicKey, withSavedKey, type KeyFile } from "../keys.js";
import { openBundle, openRepo, renderValue } from "../repo.js";
import { fail, type CliResult, type Output } from "../result.js";
import { ensureStoreDirectories, storePaths } from "../store.js";
import { SIGNING, SIGNING_USAGE, commonMembers, openForWrite, write } from "../write.js";
import { KEY_CHOICE, KEY_CHOICE_USAGE } from "./keygen.js";
import { splitArtifactName } from "./init.js";

/** A policy that is being edited. Core decides whether the result is valid. */
type Editable<T> = { -readonly [K in keyof T]: T[K] };
type PolicyEdit = (policy: Editable<Policy>) => CliResult<void>;

const POLICY_UPDATE = { ...SIGNING, reason: "text" } as const;
const POLICY_UPDATE_USAGE = `[--reason <text>] ${SIGNING_USAGE}`;
const DONE = ok(undefined);

/** Reads names that must come from a fixed list. */
function oneOf<T extends string>(values: readonly string[], allowed: readonly T[], what: string): CliResult<readonly T[]> {
  const unknown = values.find((value) => !(allowed as readonly string[]).includes(value));
  return unknown === undefined ? ok(values as readonly T[]) : fail(`Unknown ${what} "${unknown}" (use ${allowed.join(", ")})`);
}

export function parseRoles(values: readonly string[]): CliResult<readonly Role[]> {
  return oneOf(values, ROLES, "role");
}

/** Reads repeated `<name>=<value>,<value>` options. A name without values gets an empty list. */
function readLists<T extends string>(
  items: readonly string[],
  option: string,
  parse: (values: readonly string[]) => CliResult<readonly T[]>,
): CliResult<Readonly<Record<string, readonly T[]>>> {
  const lists = new Map<string, readonly T[]>();
  for (const item of items) {
    const pair = splitPair(item, option);
    if (!pair.ok) return pair;
    const [name, text] = pair.value;
    const values = parse(text.split(",").filter((value) => value !== ""));
    if (!values.ok) return values;
    lists.set(name, values.value);
  }
  return ok(Object.fromEntries(lists));
}

/** Signs a policy that replaces the active one. */
async function replacePolicy(
  context: Context,
  values: Values<typeof POLICY_UPDATE>,
  edit: PolicyEdit,
  extra: Readonly<Record<string, unknown>> = {},
): Promise<CliResult<Output>> {
  const opened = await openForWrite(context);
  if (!opened.ok) return opened;
  const repo = opened.value;
  const policy: Editable<Policy> = { ...repo.state.activePolicy };
  const edited = edit(policy);
  if (!edited.ok) return edited;
  const reason = values.reason !== undefined ? { reason: values.reason } : {};
  const draft = { ...commonMembers(context, repo, values["signed-at"]), kind: "policy" as const, policy, ...reason };
  return write(context, repo, values, draft, undefined, { replaces: repo.state.activePolicyDigest, ...extra });
}

export const policyShow = command({
  summary: "Show the active policy",
  usage: "policy show",
  options: {},
  async run(context) {
    const opened = await openRepo(context);
    if (!opened.ok) return opened;
    const { activePolicyDigest, activePolicy } = opened.value.state;
    const keys = Object.values(activePolicy.keys).map(
      (key) => `  ${key.id} (${keyProfile(key)}) roles=${key.roles.join(",")}${key.approvalScopes ? ` scopes=${key.approvalScopes.join(",")}` : ""}`,
    );
    const { keys: _, ...rest } = activePolicy;
    return ok({
      value: { activePolicyDigest, policy: activePolicy },
      lines: [`Policy ${activePolicyDigest}`, "keys:", ...keys, ...renderValue(rest)],
    });
  },
});

export const policyAdmit = command({
  summary: "Register a key, or replace the entry of one",
  usage: `policy admit <id> --roles <role>,... [--public-key <file|json> | --generate ${KEY_CHOICE_USAGE}]
       [--credential-id <id>] [--approval-scopes <scope>,...] [--not-before <ms>] [--not-after <ms>]
       ${POLICY_UPDATE_USAGE}`,
  options: {
    ...POLICY_UPDATE,
    ...KEY_CHOICE,
    "key-id": "text",
    roles: "csv",
    "public-key": "text",
    "key-file": "text",
    generate: "flag",
    "credential-id": "text",
    "approval-scopes": "csv",
    "not-before": "integer",
    "not-after": "integer",
  },
  async run(context, values, [positional, ...rest]) {
    const { io, globals } = context;
    const id = values["key-id"] ?? positional;
    if (id === undefined || rest.length > 0) return fail("Name one key: policy admit <id>");
    const roles = parseRoles(values.roles ?? []);
    if (!roles.ok) return roles;
    const given = values["public-key"] ?? values["key-file"];
    if (values.generate && given !== undefined) return fail("--generate and --public-key exclude each other");
    const paths = storePaths(globals.dir);
    let generated: KeyFile | undefined;
    let material;
    if (given !== undefined) {
      const key = await readPublicKey(io, given);
      if (!key.ok) return key;
      material = key.value;
    } else {
      const choice = chooseKey(values.type, values["hybrid-with"], values.companion);
      if (!choice.ok) return choice;
      const file = values.generate ? await generateKeyFile(id, choice.value) : await readKeyFile(id, paths.keys, context);
      if (!file.ok) return file;
      if (values.generate) generated = file.value;
      material = materialOf(file.value);
    }
    const entry: KeyEntry = {
      id,
      ...material,
      ...(values["credential-id"] !== undefined ? { credentialId: values["credential-id"] } : {}),
      roles: roles.value,
      ...(values["not-before"] !== undefined ? { notBefore: values["not-before"] } : {}),
      ...(values["not-after"] !== undefined ? { notAfter: values["not-after"] } : {}),
      ...(values["approval-scopes"] ? { approvalScopes: values["approval-scopes"] } : {}),
    };
    const extra = { keyId: id, profile: keyProfile(entry) };
    const edit: PolicyEdit = (policy) => {
      policy.keys = { ...policy.keys, [id]: entry };
      return DONE;
    };
    if (!generated) return replacePolicy(context, values, edit, extra);
    const ready = await ensureStoreDirectories(paths);
    if (!ready.ok) return ready;
    const keyFile = join(paths.keys, keyFileName(id));
    return withSavedKey(keyFile, generated, () => replacePolicy(context, values, edit, { ...extra, keyFile }));
  },
});

export const policyRemove = command({
  summary: "Drop a key from the policy without revoking it",
  usage: `policy remove <id>... ${POLICY_UPDATE_USAGE}`,
  options: POLICY_UPDATE,
  async run(context, values, positionals) {
    if (positionals.length === 0) return fail("Name the keys to remove");
    return replacePolicy(context, values, (policy) => {
      const unknown = positionals.find((id) => !Object.hasOwn(policy.keys, id));
      if (unknown !== undefined) return fail(`The policy has no key "${unknown}"`);
      policy.keys = Object.fromEntries(Object.entries(policy.keys).filter(([id]) => !positionals.includes(id)));
      return DONE;
    }, { removed: positionals });
  },
});

export const policyGate = command({
  summary: "Add, replace, or remove an approval gate",
  usage: `policy gate <scope> [--k <n>] [--roles <role>,...] [--refs <name>,...] [--path-prefixes <prefix>,...]
       [--require-webauthn] [--device-bound-only] [--distinct-from-author true|false] [--remove] ${POLICY_UPDATE_USAGE}`,
  options: {
    ...POLICY_UPDATE,
    k: "integer",
    roles: "csv",
    refs: "csv",
    "path-prefixes": "csv",
    "require-webauthn": "flag",
    "device-bound-only": "flag",
    "distinct-from-author": "toggle",
    remove: "flag",
  },
  async run(context, values, [scope, ...rest]) {
    if (scope === undefined || rest.length > 0) return fail("Name one scope: policy gate <scope>");
    const roles = values.roles ? parseRoles(values.roles) : undefined;
    if (roles && !roles.ok) return roles;
    const gate: ApprovalGate = {
      scope,
      k: values.k ?? 1,
      ...(roles ? { roles: roles.value } : {}),
      ...(values.refs ? { refs: values.refs } : {}),
      ...(values["path-prefixes"] ? { pathPrefixes: values["path-prefixes"] } : {}),
      ...(values["require-webauthn"] ? { requireWebAuthn: true } : {}),
      ...(values["device-bound-only"] ? { deviceBoundOnly: true } : {}),
      ...(values["distinct-from-author"] !== undefined ? { distinctFromAuthor: values["distinct-from-author"] } : {}),
    };
    const sameSet = (a: readonly string[] | undefined, b: readonly string[] | undefined): boolean =>
      a?.length === b?.length && (a ?? []).every((value) => b!.includes(value));
    // Gates can share a scope when their paths or refs differ, so those are part of a gate's name.
    const isNamed = (other: ApprovalGate): boolean =>
      other.scope === scope && sameSet(other.pathPrefixes, gate.pathPrefixes) && sameSet(other.refs, gate.refs);
    return replacePolicy(context, values, (policy) => {
      const gates = policy.approvalGates ?? [];
      const at = gates.findIndex(isNamed);
      if (values.remove && at === -1) return fail(`The policy has no gate "${scope}" with these refs and path prefixes`);
      const next = values.remove ? gates.toSpliced(at, 1) : at === -1 ? [...gates, gate] : gates.with(at, gate);
      if (next.length > 0) policy.approvalGates = next;
      else delete policy.approvalGates;
      return DONE;
    }, { scope });
  },
});

const SETTINGS = {
  k: "integer",
  roles: "csv",
  "distinct-from-author": "toggle",
  "policy-k": "integer",
  "policy-roles": "csv",
  "emergency-k": "integer",
  "emergency-roles": "csv",
  "protected-refs": "csv",
  "commit-roles": "list",
  "path-rule": "list",
  "kind-roles": "list",
  "topic-roles": "list",
  "pin-roles": "text",
  "executor-roles": "csv",
  "allowed-key-types": "csv",
  "allowed-key-types-by-kind": "list",
  "allowed-origins": "csv",
  "device-bound-only": "toggle",
  "checkpoint-keys": "csv",
  "checkpoint-k": "integer",
  "ref-mode": "list",
  "max-delegation-ttl-ms": "integer",
  "policy-source": "text",
  "policy-source-profile": "text",
} as const satisfies OptionSpec;

/** The policy members that `--unset` can drop. `keys` and `promotionQuorum` are required. */
const OPTIONAL_MEMBERS = [
  "policyQuorum",
  "emergencyRevocation",
  "protectedRefs",
  "commitRolesByRef",
  "pathRules",
  "kindRoles",
  "topicRoles",
  "pinRoles",
  "allowedKeyTypes",
  "allowedKeyTypesByKind",
  "deviceBoundOnly",
  "approvalGates",
  "approvalGateExecutorRoles",
  "checkpointPolicy",
  "refModes",
  "maxDelegationTtlMs",
  "allowedOrigins",
  "policySource",
] as const satisfies readonly (keyof Policy)[];

const parseProfiles = (values: readonly string[]) => oneOf(values, KEY_PROFILES, "key profile");

/** Applies the options of `policy set`. Maps are merged by name, and lists are replaced. */
function applySettings(policy: Editable<Policy>, values: Values<typeof SETTINGS>): CliResult<void> {
  const quorum = values.roles ? parseRoles(values.roles) : undefined;
  if (quorum && !quorum.ok) return quorum;
  if (values.k !== undefined || quorum || values["distinct-from-author"] !== undefined) {
    policy.promotionQuorum = {
      ...policy.promotionQuorum,
      ...(values.k !== undefined ? { k: values.k } : {}),
      ...(quorum ? { roles: quorum.value } : {}),
      ...(values["distinct-from-author"] !== undefined ? { distinctFromAuthor: values["distinct-from-author"] } : {}),
    };
  }
  const governing = values["policy-roles"] ? parseRoles(values["policy-roles"]) : undefined;
  if (governing && !governing.ok) return governing;
  if (values["policy-k"] !== undefined || governing) {
    // Without a policy quorum of its own, a policy inherits the one for promotions.
    const { k, roles } = policy.policyQuorum ?? policy.promotionQuorum;
    policy.policyQuorum = {
      ...(roles ? { roles } : {}),
      k: values["policy-k"] ?? k,
      ...(governing ? { roles: governing.value } : {}),
    };
  }
  const emergency = values["emergency-roles"] ? parseRoles(values["emergency-roles"]) : undefined;
  if (emergency && !emergency.ok) return emergency;
  if (values["emergency-k"] !== undefined || emergency) {
    const roles = emergency?.value ?? policy.emergencyRevocation?.roles;
    if (!roles) return fail("--emergency-k needs --emergency-roles");
    policy.emergencyRevocation = { k: values["emergency-k"] ?? policy.emergencyRevocation?.k ?? 1, roles };
  }
  const executors = values["executor-roles"] ? parseRoles(values["executor-roles"]) : undefined;
  if (executors && !executors.ok) return executors;
  if (executors) policy.approvalGateExecutorRoles = executors.value;
  if (values["pin-roles"] !== undefined) {
    const roles = parseRoles(values["pin-roles"].split(",").filter((role) => role !== ""));
    if (!roles.ok) return roles;
    policy.pinRoles = roles.value;
  }

  const commitRoles = readLists(values["commit-roles"], "commit-roles", parseRoles);
  if (!commitRoles.ok) return commitRoles;
  if (values["commit-roles"].length > 0) policy.commitRolesByRef = { ...policy.commitRolesByRef, ...commitRoles.value };
  const kindRoles = readLists(values["kind-roles"], "kind-roles", parseRoles);
  if (!kindRoles.ok) return kindRoles;
  const kinds = oneOf(Object.keys(kindRoles.value), OPERATIONAL_KINDS, "kind");
  if (!kinds.ok) return kinds;
  if (kinds.value.length > 0) policy.kindRoles = { ...policy.kindRoles, ...kindRoles.value };
  const topicRoles = readLists(values["topic-roles"], "topic-roles", parseRoles);
  if (!topicRoles.ok) return topicRoles;
  if (values["topic-roles"].length > 0) policy.topicRoles = { ...policy.topicRoles, ...topicRoles.value };
  const pathRules = readLists(values["path-rule"], "path-rule", parseRoles);
  if (!pathRules.ok) return pathRules;
  for (const [prefix, allowedRoles] of Object.entries(pathRules.value)) {
    policy.pathRules = [...(policy.pathRules ?? []).filter((rule) => rule.prefix !== prefix), { prefix, allowedRoles }];
  }

  const profiles = parseProfiles(values["allowed-key-types"] ?? []);
  if (!profiles.ok) return profiles;
  if (values["allowed-key-types"]) policy.allowedKeyTypes = profiles.value;
  const byKind = readLists(values["allowed-key-types-by-kind"], "allowed-key-types-by-kind", parseProfiles);
  if (!byKind.ok) return byKind;
  const signingKinds = oneOf(Object.keys(byKind.value), [...ARTIFACT_KINDS, "checkpoint"], "kind");
  if (!signingKinds.ok) return signingKinds;
  if (signingKinds.value.length > 0) policy.allowedKeyTypesByKind = { ...policy.allowedKeyTypesByKind, ...byKind.value };

  for (const item of values["ref-mode"]) {
    const pair = splitPair(item, "ref-mode");
    if (!pair.ok) return pair;
    const mode = oneOf([pair.value[1]], ["tree", "log"] as const satisfies readonly RefMode[], "ref mode");
    if (!mode.ok) return mode;
    policy.refModes = { ...policy.refModes, [pair.value[0]]: mode.value[0]! };
  }
  if (values["protected-refs"]) policy.protectedRefs = values["protected-refs"];
  if (values["allowed-origins"]) policy.allowedOrigins = values["allowed-origins"];
  if (values["device-bound-only"] !== undefined) policy.deviceBoundOnly = values["device-bound-only"];
  if (values["max-delegation-ttl-ms"] !== undefined) policy.maxDelegationTtlMs = values["max-delegation-ttl-ms"];
  if (values["checkpoint-keys"] || values["checkpoint-k"] !== undefined) {
    const keyIds = values["checkpoint-keys"] ?? policy.checkpointPolicy?.keyIds;
    if (!keyIds) return fail("--checkpoint-k needs --checkpoint-keys");
    const k = values["checkpoint-k"] ?? policy.checkpointPolicy?.k;
    policy.checkpointPolicy = { keyIds, ...(k !== undefined ? { k } : {}) };
  }
  if (values["policy-source"] !== undefined) {
    const [repoId, artifactDigest] = splitArtifactName(values["policy-source"]);
    if (artifactDigest === undefined) return fail("--policy-source takes <repoId>/<digest>");
    const profile = values["policy-source-profile"];
    policy.policySource = { repoId, artifactDigest, ...(profile !== undefined ? { profile } : {}) };
  }
  return DONE;
}

export const policySet = command({
  summary: "Change quorums, roles, key types, origins, ref modes, and other rules",
  usage: `policy set [--k <n>] [--roles <role>,...] [--distinct-from-author true|false]
       [--policy-k <n>] [--policy-roles <role>,...] [--emergency-k <n>] [--emergency-roles <role>,...]
       [--protected-refs <name>,...] [--commit-roles <ref>=<role>,...]... [--path-rule <prefix>=<role>,...]...
       [--kind-roles <kind>=<role>,...]... [--topic-roles <topic>=<role>,...]... [--pin-roles <role>,...]
       [--executor-roles <role>,...] [--allowed-key-types <profile>,...]
       [--allowed-key-types-by-kind <kind>=<profile>,...]... [--allowed-origins <origin>,...]
       [--device-bound-only true|false] [--checkpoint-keys <id>,...] [--checkpoint-k <n>]
       [--ref-mode <ref>=tree|log]... [--max-delegation-ttl-ms <ms>]
       [--policy-source <repoId>/<digest> [--policy-source-profile <name>]]
       [--unset <member>,...] ${POLICY_UPDATE_USAGE}`,
  options: { ...POLICY_UPDATE, ...SETTINGS, unset: "csv" },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("policy set takes no arguments, only options");
    const unset = oneOf(values.unset ?? [], OPTIONAL_MEMBERS, "policy member");
    if (!unset.ok) return unset;
    return replacePolicy(context, values, (policy) => {
      for (const member of unset.value) delete policy[member];
      return applySettings(policy, values);
    });
  },
});

export const policyApply = command({
  summary: "Replace the whole policy with one from a JSON file",
  usage: `policy apply <file> ${POLICY_UPDATE_USAGE}`,
  options: POLICY_UPDATE,
  async run(context, values, [path, ...rest]) {
    if (path === undefined || rest.length > 0) return fail("Name one file: policy apply <file>");
    const next = await readJsonInput(context.io, path, "policy");
    if (!next.ok) return next;
    return replacePolicy(context, values, (policy) => {
      for (const member of Object.keys(policy)) delete (policy as Record<string, unknown>)[member];
      Object.assign(policy, next.value);
      return DONE;
    });
  },
});

function renderMatch({ matched, sourcePolicyDigest, differences }: PolicySourceMatch): readonly string[] {
  return [
    matched ? `The active policy equals its source ${sourcePolicyDigest}` : `The active policy differs from its source ${sourcePolicyDigest}`,
    ...differences.map(({ pointer, before, after }) => `  ${pointer || "/"}: ${JSON.stringify(before) ?? "(absent)"} -> ${JSON.stringify(after) ?? "(absent)"}`),
  ];
}

export const policyCheckSource = command({
  summary: "Compare the active policy with the one it names as its source",
  usage: "policy check-source <bundle of the source repository>",
  options: {},
  async run(context, _values, [path, ...rest]) {
    if (path === undefined || rest.length > 0) return fail("Name one bundle: policy check-source <bundle>");
    const opened = await openRepo(context);
    if (!opened.ok) return opened;
    // --expected-id names the repository that is checked, not the one its policy came from.
    const source = await openBundle({ ...context, globals: { ...context.globals, expectedId: undefined } }, path);
    if (!source.ok) return source;
    const match = policyMatchesSource(opened.value.state, source.value.state);
    return match.ok ? ok({ value: match.value, lines: renderMatch(match.value), exitCode: match.value.matched ? 0 : 1 }) : match;
  },
});
