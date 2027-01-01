import {
  all,
  ascending,
  boolean,
  integer,
  list,
  map,
  object,
  oneOf,
  own,
  problem,
  text,
  type Check,
  type Problem,
} from "./checks.js";
import { base64UrlToBytes } from "./encoding.js";
import { LIMITS, digest, keyId, opaque, pathPrefix, refName, repoId, symbol, timestamp } from "./grammar.js";
import { prefixCovers } from "./grammar.js";
import { decodePublicKey, keyMaterials, keyProfile } from "./keys.js";
import {
  ARTIFACT_KINDS,
  KEY_PROFILES,
  KEY_TYPES,
  OPERATIONAL_KINDS,
  ROLES,
  type ApprovalGate,
  type KeyEntry,
  type KeyMaterial,
  type KeyProfile,
  type KeyType,
  type OperationalKind,
  type Policy,
  type Role,
  type SigningKind,
} from "./types.js";

const MAX_QUORUM = 64;

export const roles: Check = list(oneOf(ROLES), {});
const nonEmptyRoles: Check = list(oneOf(ROLES), { min: 1 });
const quorumCount: Check = integer(1, MAX_QUORUM);
const profiles: Check = list(oneOf(KEY_PROFILES), { min: 1 });

export const credentialId: Check = text(
  "a base64url credential ID of 1 to 1,024 characters",
  (value) => value.length >= 1 && value.length <= 1024 && base64UrlToBytes(value).ok,
);

const publicKeyBytes: Check = (value, path) => {
  const key = value as KeyMaterial;
  for (const [component, at] of [
    [key, path],
    [key.companion, `${path}.companion`],
  ] as const) {
    if (!component) continue;
    const decoded = decodePublicKey(component.type, component.publicKey);
    if (!decoded.ok) return problem(`${at}.publicKey`, decoded.error.message);
  }
  return key.companion && key.type === "ml-dsa-65"
    ? problem(`${path}.companion`, "A hybrid key pairs a classical key with ml-dsa-65")
    : undefined;
};

const anyText: Check = text("a string", () => true);
const companion: Check = object({ type: oneOf(["ml-dsa-65"]), publicKey: anyText });

/** The `delegateKey` of a delegation (§5.11). */
export const delegateKey: Check = all(
  object(
    { type: oneOf(KEY_TYPES.filter((type: KeyType) => type !== "webauthn-es256")), publicKey: anyText },
    { companion },
  ),
  publicKeyBytes,
);

const keyEntry: Check = all(
  object(
    { id: keyId, type: oneOf(KEY_TYPES), publicKey: anyText, roles },
    {
      companion,
      credentialId,
      notBefore: timestamp,
      notAfter: timestamp,
      approvalScopes: list(symbol, { max: 256 }),
    },
  ),
  publicKeyBytes,
  (value, path) => {
    const key = value as KeyEntry;
    if (key.credentialId !== undefined && key.type !== "webauthn-es256") {
      return problem(`${path}.credentialId`, "Only a webauthn-es256 key has a credential ID");
    }
    if (key.notBefore !== undefined && key.notAfter !== undefined && key.notBefore > key.notAfter) {
      return problem(`${path}.notBefore`, "The validity window is empty");
    }
    return undefined;
  },
);

const keys: Check = all(map(keyId, keyEntry, { min: 1, max: 256 }), (value, path) => {
  const seen = new Set<string>();
  for (const [id, key] of Object.entries(value as Policy["keys"])) {
    if (key.id !== id) return problem(`${path}.${id}.id`, "The ID differs from the member name");
    for (const material of keyMaterials(key)) {
      if (seen.has(material)) return problem(`${path}.${id}`, "Two keys share public key bytes");
      seen.add(material);
    }
  }
  return undefined;
});

const quorum: Check = object({ k: quorumCount }, { roles: nonEmptyRoles, distinctFromAuthor: boolean });
const refList: Check = list(refName, { min: 1, max: 256 });

const gate: Check = object(
  { scope: symbol, k: quorumCount },
  {
    roles,
    refs: refList,
    pathPrefixes: all(list(pathPrefix, { min: 1, max: 256 }), ascending),
    requireWebAuthn: boolean,
    deviceBoundOnly: boolean,
    distinctFromAuthor: boolean,
  },
);

const policyShape: Check = object(
  { keys, promotionQuorum: quorum },
  {
    policyQuorum: quorum,
    emergencyRevocation: object({ k: quorumCount, roles: nonEmptyRoles }),
    protectedRefs: list(refName, { max: 256 }),
    commitRolesByRef: map(refName, roles, { max: 256 }),
    pathRules: list(object({ prefix: pathPrefix, allowedRoles: roles }), { max: 256 }, "repeatable"),
    kindRoles: map(oneOf(OPERATIONAL_KINDS), roles),
    topicRoles: map(symbol, roles, { max: 256 }),
    pinRoles: roles,
    allowedKeyTypes: profiles,
    allowedKeyTypesByKind: map(oneOf([...ARTIFACT_KINDS, "checkpoint"]), profiles, { max: 10 }),
    deviceBoundOnly: boolean,
    approvalGates: list(gate, { max: 128 }, "repeatable"),
    approvalGateExecutorRoles: roles,
    checkpointPolicy: object({ keyIds: list(keyId, { min: 1, max: 256 }) }, { k: quorumCount }),
    refModes: map(refName, oneOf(["tree", "log"]), { max: 256 }),
    maxDelegationTtlMs: integer(1, LIMITS.durationMs),
    allowedOrigins: list(anyText, { min: 1 }),
    policySource: object({ repoId, artifactDigest: digest }, { profile: opaque }),
  },
);

const DEFAULT_KIND_ROLES: Readonly<Record<OperationalKind, readonly Role[]>> = {
  stage: ["stage", "contributor", "steward", "promoter"],
  approval: ["approver", "promoter"],
  record: ["contributor", "steward", "promoter", "observer"],
  delegation: ["steward", "promoter"],
};
const DEFAULT_COMMIT_ROLES: readonly Role[] = ["promoter", "steward", "contributor"];
const DEFAULT_GATE_ROLES: readonly Role[] = ["approver", "promoter"];

export interface Quorum {
  readonly k: number;
  readonly roles: readonly Role[];
}

export function promotionQuorum(policy: Policy): Quorum {
  return { k: policy.promotionQuorum.k, roles: policy.promotionQuorum.roles ?? ["promoter"] };
}

export function policyQuorum(policy: Policy): Quorum {
  return policy.policyQuorum
    ? { k: policy.policyQuorum.k, roles: policy.policyQuorum.roles ?? ["promoter"] }
    : promotionQuorum(policy);
}

/** The roles that may sign an operational kind, before any topic override (§4.3). */
export function kindRoles(policy: Policy, kind: OperationalKind): readonly Role[] {
  return own(policy.kindRoles as Record<string, readonly Role[]> | undefined, kind) ?? DEFAULT_KIND_ROLES[kind];
}

export function recordRoles(policy: Policy, topic: string): readonly Role[] {
  return own(policy.topicRoles, topic) ?? kindRoles(policy, "record");
}

export function commitRoles(policy: Policy, ref: string): readonly Role[] {
  return (
    own(policy.commitRolesByRef, ref) ??
    (isProtectedRef(policy, ref) ? promotionQuorum(policy).roles : DEFAULT_COMMIT_ROLES)
  );
}

export function pinRoles(policy: Policy): readonly Role[] {
  return policy.pinRoles ?? promotionQuorum(policy).roles;
}

export function isProtectedRef(policy: Policy, ref: string): boolean {
  return ref === "main" || (policy.protectedRefs?.includes(ref) ?? false);
}

export function holdsRole(key: { readonly roles: readonly Role[] }, allowed: readonly Role[]): boolean {
  return key.roles.some((role) => allowed.includes(role));
}

/** Whether a key is valid at a time. Both ends of its window belong to it (§4.3). */
export function isInWindow(key: { readonly notBefore?: number; readonly notAfter?: number }, at: number): boolean {
  return (key.notBefore === undefined || at >= key.notBefore) && (key.notAfter === undefined || at <= key.notAfter);
}

/** The profiles allowed for a kind (§4.4, §4.5). */
export function allowedProfiles(policy: Policy, kind: SigningKind): readonly KeyProfile[] {
  return (
    own(policy.allowedKeyTypesByKind as Record<string, readonly KeyProfile[]> | undefined, kind) ??
    policy.allowedKeyTypes ??
    KEY_PROFILES
  );
}

/** Whether the policy lets a key of this profile sign this kind (§4.4, §4.5). */
export function isProfileAllowed(policy: Policy, kind: SigningKind, key: KeyMaterial): boolean {
  return allowedProfiles(policy, kind).includes(keyProfile(key));
}

/** A gate with every default and inherited setting resolved (§8.1). */
export interface EffectiveGate {
  /** Absent on the implicit gate of §8.6. */
  readonly scope?: string;
  readonly pathPrefixes?: readonly string[];
  readonly k: number;
  readonly roles: readonly Role[];
  readonly requireWebAuthn: boolean;
  readonly deviceBoundOnly: boolean;
  readonly distinctFromAuthor: boolean;
}

export function effectiveGate(policy: Policy, gate: ApprovalGate): EffectiveGate {
  const deviceBoundOnly = gate.deviceBoundOnly === true || policy.deviceBoundOnly === true;
  return {
    scope: gate.scope,
    ...(gate.pathPrefixes ? { pathPrefixes: gate.pathPrefixes } : {}),
    k: gate.k,
    roles: gate.roles ?? DEFAULT_GATE_ROLES,
    requireWebAuthn: gate.requireWebAuthn === true || deviceBoundOnly,
    deviceBoundOnly,
    distinctFromAuthor: gate.distinctFromAuthor ?? policy.promotionQuorum.distinctFromAuthor ?? false,
  };
}

/** The gate a stage has when no gate of the policy applies to it (§8.6). */
export function implicitGate(policy: Policy): EffectiveGate {
  const deviceBoundOnly = policy.deviceBoundOnly === true;
  return {
    ...promotionQuorum(policy),
    requireWebAuthn: deviceBoundOnly,
    deviceBoundOnly,
    distinctFromAuthor: policy.promotionQuorum.distinctFromAuthor ?? false,
  };
}

/** The gates that apply to a ref, with or without `pathPrefixes` (§8.1). Any one closes it to direct commits. */
export function applicableGates(policy: Policy, ref: string): readonly EffectiveGate[] {
  return (policy.approvalGates ?? [])
    .filter((candidate) => (candidate.refs ? candidate.refs.includes(ref) : isProtectedRef(policy, ref)))
    .map((candidate) => effectiveGate(policy, candidate));
}

/** The gates on a ref that apply to a tree-mode stage with these changed paths (§8.1). */
export function gatesForPaths(gates: readonly EffectiveGate[], changedPaths: readonly string[]): readonly EffectiveGate[] {
  return gates.filter(
    ({ pathPrefixes }) =>
      !pathPrefixes || changedPaths.some((path) => pathPrefixes.some((prefix) => prefixCovers(prefix, path))),
  );
}

export interface EligibilityCount {
  readonly what: string;
  readonly required: number;
  readonly eligible: number;
}

/** The counts of §4.7 that keep a policy usable, over the keys that `isUsable` accepts. */
export function eligibilityCounts(
  policy: Policy,
  signedAt: number,
  isUsable: (key: KeyEntry) => boolean = () => true,
): readonly EligibilityCount[] {
  const usable = Object.values(policy.keys).filter((key) => isInWindow(key, signedAt) && isUsable(key));
  const count = (
    what: string,
    required: number,
    kind: SigningKind,
    test: (key: KeyEntry) => boolean,
  ): EligibilityCount => ({
    what,
    required,
    eligible: usable.filter((key) => isProfileAllowed(policy, kind, key) && test(key)).length,
  });
  const governing = policyQuorum(policy);
  const promoting = promotionQuorum(policy);
  const counts = [
    count("policyQuorum for policy", governing.k, "policy", (key) => holdsRole(key, governing.roles)),
    count("policyQuorum for revocation", governing.k, "revocation", (key) => holdsRole(key, governing.roles)),
    count("promotionQuorum", promoting.k, "promote", (key) => holdsRole(key, promoting.roles)),
  ];
  for (const gate of policy.approvalGates ?? []) {
    const { scope, k, roles: gateRoles, requireWebAuthn } = effectiveGate(policy, gate);
    counts.push(
      count(
        `approval gate ${gate.scope}`,
        k,
        "approval",
        (key) =>
          holdsRole(key, gateRoles) &&
          holdsRole(key, kindRoles(policy, "approval")) &&
          (key.approvalScopes?.includes(scope!) ?? false) &&
          (!requireWebAuthn || key.type === "webauthn-es256"),
      ),
    );
  }
  const { checkpointPolicy, emergencyRevocation } = policy;
  if (checkpointPolicy) {
    counts.push(
      count("checkpointPolicy", checkpointPolicy.k ?? 1, "checkpoint", (key) =>
        checkpointPolicy.keyIds.includes(key.id),
      ),
    );
  }
  if (emergencyRevocation) {
    counts.push(
      count("emergencyRevocation", emergencyRevocation.k, "revocation", (key) =>
        holdsRole(key, emergencyRevocation.roles),
      ),
    );
  }
  return counts;
}

/** Whether two gates have one scope and one list of path prefixes, and apply to a common ref (§4.7). */
function gatesCollide(policy: Policy, a: ApprovalGate, b: ApprovalGate): boolean {
  // No path contains U+0000, so the joined lists are equal exactly when the lists are.
  const samePaths = a.pathPrefixes?.join("\0") === b.pathPrefixes?.join("\0");
  return a.scope === b.scope && samePaths && shareRef(policy, a, b);
}

function shareRef(policy: Policy, a: ApprovalGate, b: ApprovalGate): boolean {
  if (a.refs && b.refs) return a.refs.some((ref) => b.refs!.includes(ref));
  const named = a.refs ?? b.refs;
  return named === undefined || named.some((ref) => isProtectedRef(policy, ref));
}

/** Everything about a policy that can be decided from the artifact that carries it (§4.1, §4.7). */
export function checkPolicy(value: unknown, path: string, signedAt: number): Problem | undefined {
  const shape = policyShape(value, path);
  if (shape) return shape;
  const policy = value as Policy;
  if (own(policy.refModes, "main") === "log") return problem(`${path}.refModes.main`, "main is a tree ref");
  for (const id of policy.checkpointPolicy?.keyIds ?? []) {
    if (!own(policy.keys, id)) return problem(`${path}.checkpointPolicy.keyIds`, `Key ${id} is not registered`);
  }
  const allowed = policy.allowedKeyTypes ?? KEY_PROFILES;
  for (const [kind, narrowed] of Object.entries(policy.allowedKeyTypesByKind ?? {})) {
    if (!narrowed.every((profile) => allowed.includes(profile))) {
      return problem(`${path}.allowedKeyTypesByKind.${kind}`, "A profile is not in allowedKeyTypes");
    }
  }
  const gates = policy.approvalGates ?? [];
  for (let i = 0; i < gates.length; i++) {
    for (let j = 0; j < i; j++) {
      if (gatesCollide(policy, gates[i]!, gates[j]!)) {
        return problem(`${path}.approvalGates[${i}]`, "Two gates with one scope and the same paths apply to a common ref");
      }
    }
  }
  const short = eligibilityCounts(policy, signedAt).find(({ required, eligible }) => eligible < required);
  return short && problem(path, `${short.what} needs ${short.required} keys and ${short.eligible} are eligible`);
}
