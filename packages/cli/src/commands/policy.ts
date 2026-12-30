import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  DELEGATABLE_ARTIFACT_KINDS,
  err,
  FORMAT_VERSION,
  isProtectedRef,
  isValidApprovalScope,
  ok,
  ROLES,
  validateApprovalGate,
  validateCheckpointPolicy,
  validateDelegationAuthority,
  type ApprovalGate,
  type CheckpointPolicy,
  type DelegatableArtifactKind,
  type DelegationAuthority,
  type EmergencyRevocationRule,
  type Policy,
  type PolicyManifestUnsigned,
  type Role,
  type SignerEntry,
  type SignerPublicKey,
} from "@bedstone/core";
import { summarizePolicy, type CliIo } from "../io.js";
import {
  createLocalEd25519Key,
  loadLocalEd25519Key,
  parsePublicKeyInput,
  sanitizeKeyFileName,
  saveLocalEd25519Key,
} from "../keys.js";
import {
  loadRepoForRead,
  loadRepoForWrite,
  mergeGlobalOptions,
  parseCommaOrRepeatList,
  parseCommandArgs,
  parseIntFlag,
  parseStringList,
  signAndCommitArtifact,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

const ROLE_SET = new Set<string>(ROLES);
const DELEGATABLE_KIND_SET = new Set<string>(DELEGATABLE_ARTIFACT_KINDS);

function resolvePolicyUpdateTarget(
  state: import("@bedstone/core").VerifiedRepoState,
  explicitRef: string | undefined,
): {
  readonly ref: string;
  readonly parentDigest: string;
  readonly parentPolicy: Policy;
  readonly parentPolicyDigest: string;
} {
  const ref = explicitRef ?? "policy";
  const parentDigest = Object.hasOwn(state.refs, ref)
    ? state.refs[ref]!
    : state.activePolicyDigest;
  return {
    ref,
    parentDigest,
    parentPolicy: state.activePolicy,
    parentPolicyDigest: state.activePolicyDigest,
  };
}

function parseRoles(rawRoles: readonly string[]): { ok: true; roles: Role[] } | { ok: false; message: string } {
  if (rawRoles.length === 0) {
    return { ok: false, message: "At least one role is required (--roles stage,contributor)" };
  }
  const seen = new Set<Role>();
  const out: Role[] = [];
  for (const r of rawRoles) {
    if (!ROLE_SET.has(r)) {
      return {
        ok: false,
        message: `Unknown role "${r}" (expected: ${ROLES.join(", ")})`,
      };
    }
    const role = r as Role;
    if (!seen.has(role)) {
      seen.add(role);
      out.push(role);
    }
  }
  return { ok: true, roles: out };
}

export async function runPolicyCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const first = args[0];
  let sub = "show";
  let rest = args;
  if (
    first === "show" ||
    first === "admit" ||
    first === "revoke" ||
    first === "quorum" ||
    first === "gates" ||
    first === "checkpoint"
  ) {
    sub = first;
    rest = args.slice(1);
  }

  if (sub === "checkpoint") {
    return runPolicyCheckpointSubcommand(rest, baseGlobals, io);
  }

  if (sub === "show") {
    const parsed = parseCommandArgs(rest, {
      ref: { type: "string" },
    });
    if (!parsed.ok) return parsed;
    const { values } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);
    const loaded = await loadRepoForRead(globals, io);
    if (!loaded.ok) return loaded;
    const { state } = loaded.value;
    const ref = typeof values["ref"] === "string" ? values["ref"] : undefined;
    const protectedRef =
      ref !== undefined ? isProtectedRef(ref, state.activePolicy) : undefined;
    const recordedRefPolicyDigest =
      ref !== undefined && Object.hasOwn(state.policyDigestByRef, ref)
        ? state.policyDigestByRef[ref]
        : undefined;
    const governingPolicy = state.activePolicy;
    const governingPolicyDigest = state.activePolicyDigest;
    const lastRecordedRefPolicyDigest =
      recordedRefPolicyDigest !== undefined &&
      recordedRefPolicyDigest !== governingPolicyDigest
        ? recordedRefPolicyDigest
        : undefined;
    const summary = summarizePolicy(governingPolicy);

    const data = {
      bedstoneId: state.bedstoneId,
      activePolicyDigest: state.activePolicyDigest,
      governingPolicyDigest,
      ...(ref !== undefined ? { ref, protectedRef } : {}),
      ...(lastRecordedRefPolicyDigest !== undefined
        ? { lastRecordedRefPolicyDigest }
        : {}),
      policy: summary,
    };
    const human = [
      `Policy for ${state.bedstoneId}${ref ? ` (ref=${ref}, ${protectedRef ? "protected" : "unprotected"})` : ""}`,
      `  governingPolicy: ${governingPolicyDigest}`,
      ...(lastRecordedRefPolicyDigest !== undefined
        ? [`  lastRecordedRefPolicy: ${lastRecordedRefPolicyDigest}`]
        : []),
      `  promotionQuorum: k=${summary.promotionQuorum.k}${summary.promotionQuorum.distinctFromAuthor ? " distinctFromAuthor=true" : ""}`,
      ...(summary.emergencyRevocation
        ? [
            `  emergencyRevocation: k=${summary.emergencyRevocation.k} roles=[${summary.emergencyRevocation.roles.join(", ")}]`,
          ]
        : []),
      ...(summary.approvalGateExecutorRoles
        ? [
            `  approvalGateExecutorRoles: [${summary.approvalGateExecutorRoles.join(", ")}]`,
          ]
        : []),
      ...(summary.approvalGates && summary.approvalGates.length > 0
        ? [
            `  approvalGates (${summary.approvalGates.length}):`,
            ...summary.approvalGates.map(
              (g) =>
                `    ${g.scope}: k=${g.k}${g.refs ? ` refs=[${g.refs.join(",")}]` : " refs=[protected]"}${g.requireWebAuthn ? " webauthn" : ""}${g.deviceBoundOnly ? " deviceBound" : ""}${g.distinctFromAuthor ? " distinctFromAuthor" : ""}`,
            ),
          ]
        : []),
      ...(summary.policySource
        ? [
            `  policySource: ${summary.policySource.bedstoneId}@${summary.policySource.artifactDigest.slice(0, 12)}${summary.policySource.profile ? ` (${summary.policySource.profile})` : ""}`,
          ]
        : []),
      ...(summary.checkpointPolicy
        ? [
            `  checkpointPolicy: k=${summary.checkpointPolicy.k ?? 1} signers=[${summary.checkpointPolicy.signerIds.join(", ")}]`,
          ]
        : []),
      `  deviceBoundOnly: ${summary.deviceBoundOnly}`,
      `  signers (${summary.activeSignerCount} active / ${summary.signerCount} total):`,
      ...summary.signers.map(
        (s) =>
          `    ${s.id} (${s.algorithm}) [${s.roles.join(", ")}]${s.revoked ? " REVOKED" : ""}${s.notAfter !== undefined ? ` expires=${s.notAfter}` : ""}${s.approvalScopes ? ` scopes=[${s.approvalScopes.join(",")}]` : ""}${s.delegation ? ` delegate=[${s.delegation.allowedKinds.join(",")}] maxTtl=${s.delegation.maxTtlMs}ms` : ""}`,
      ),
    ].join("\n");
    return ok({ data, human });
  }

  if (sub === "admit") {
    const parsed = parseCommandArgs(rest, {
      "key-id": { type: "string" },
      roles: { type: "string", multiple: true },
      "public-key": { type: "string" },
      "key-file": { type: "string" },
      "credential-id": { type: "string" },
      algorithm: { type: "string" },
      jwk: { type: "boolean" },
      generate: { type: "boolean" },
      "not-before": { type: "string" },
      "not-after": { type: "string" },
      "delegate-kinds": { type: "string", multiple: true },
      "delegate-max-ttl-ms": { type: "string" },
      "delegate-paths": { type: "string", multiple: true },
      "delegate-refs": { type: "string", multiple: true },
      "delegate-base-commits": { type: "string", multiple: true },
      "delegate-max-stage-ttl-ms": { type: "string" },
      "approval-scopes": { type: "string", multiple: true },
      reason: { type: "string" },
      ref: { type: "string" },
      key: { type: "string", multiple: true },
      "signature-file": { type: "string", multiple: true },
      "signed-at": { type: "string" },
    });
    if (!parsed.ok) return parsed;
    const { values, positionals } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);

    const targetKeyId =
      typeof values["key-id"] === "string" ? values["key-id"] : positionals[0];
    if (!targetKeyId) {
      return err({
        code: "InvalidManifest",
        message: "policy admit requires --key-id <id>",
      });
    }

    const rolesParsed = parseRoles(parseCommaOrRepeatList(values["roles"]));
    if (!rolesParsed.ok) {
      return err({ code: "InvalidManifest", message: rolesParsed.message });
    }

    const notBeforeRes = parseIntFlag(values["not-before"], "not-before", 0);
    if (!notBeforeRes.ok) return notBeforeRes;
    const notAfterRes = parseIntFlag(values["not-after"], "not-after", 0);
    if (!notAfterRes.ok) return notAfterRes;
    const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
    if (!signedAtRes.ok) return signedAtRes;
    const delegateMaxTtlRes = parseIntFlag(
      values["delegate-max-ttl-ms"],
      "delegate-max-ttl-ms",
      1,
    );
    if (!delegateMaxTtlRes.ok) return delegateMaxTtlRes;
    const delegateMaxStageTtlRes = parseIntFlag(
      values["delegate-max-stage-ttl-ms"],
      "delegate-max-stage-ttl-ms",
      1,
    );
    if (!delegateMaxStageTtlRes.ok) return delegateMaxStageTtlRes;

    const delegateKindsRaw = parseCommaOrRepeatList(values["delegate-kinds"]);
    const delegatePathsRaw = parseCommaOrRepeatList(values["delegate-paths"]);
    const delegateRefsRaw = parseCommaOrRepeatList(values["delegate-refs"]);
    const delegateBaseCommitsRaw = parseCommaOrRepeatList(
      values["delegate-base-commits"],
    );
    const hasAnyDelegateFlag =
      delegateKindsRaw.length > 0 ||
      delegateMaxTtlRes.value !== undefined ||
      delegatePathsRaw.length > 0 ||
      delegateRefsRaw.length > 0 ||
      delegateBaseCommitsRaw.length > 0 ||
      delegateMaxStageTtlRes.value !== undefined;

    let delegationAuthority: DelegationAuthority | undefined;
    if (hasAnyDelegateFlag) {
      if (delegateKindsRaw.length === 0 || delegateMaxTtlRes.value === undefined) {
        return err({
          code: "InvalidManifest",
          message:
            "Delegation authority requires both --delegate-kinds <list> and --delegate-max-ttl-ms <ms>",
        });
      }
      const seenKinds = new Set<string>();
      const validKinds: DelegatableArtifactKind[] = [];
      for (const k of delegateKindsRaw) {
        if (!DELEGATABLE_KIND_SET.has(k)) {
          return err({
            code: "InvalidManifest",
            message: `Invalid --delegate-kinds entry "${k}" (allowed: ${DELEGATABLE_ARTIFACT_KINDS.join(", ")})`,
          });
        }
        if (!seenKinds.has(k)) {
          seenKinds.add(k);
          validKinds.push(k as DelegatableArtifactKind);
        }
      }
      const candidate: DelegationAuthority = {
        allowedKinds: validKinds,
        maxTtlMs: delegateMaxTtlRes.value,
        ...(delegatePathsRaw.length > 0
          ? { allowedPathPrefixes: delegatePathsRaw }
          : {}),
        ...(delegateRefsRaw.length > 0
          ? { allowedTargetRefs: delegateRefsRaw }
          : {}),
        ...(delegateBaseCommitsRaw.length > 0
          ? { allowedBaseCommits: delegateBaseCommitsRaw }
          : {}),
        ...(delegateMaxStageTtlRes.value !== undefined
          ? { maxStageTtlMs: delegateMaxStageTtlRes.value }
          : {}),
      };
      const delVal = validateDelegationAuthority(candidate, "delegation");
      if (!delVal.ok) return delVal;
      delegationAuthority = delVal.value;
    }

    const repoRes = await loadRepoForWrite(globals, io);
    if (!repoRes.ok) return repoRes;
    const repo = repoRes.value;
    const state = repo.state;
    const { ref, parentDigest, parentPolicy, parentPolicyDigest } =
      resolvePolicyUpdateTarget(
        state,
        typeof values["ref"] === "string" ? values["ref"] : undefined,
      );

    const algorithm =
      values["algorithm"] === "webauthn-es256" ? "webauthn-es256" : "ed25519";
    const useJwk = values["jwk"] === true;

    let publicKey: SignerPublicKey;
    let pendingGeneratedKey: {
      path: string;
      file: Parameters<typeof saveLocalEd25519Key>[1];
    } | null = null;
    let generatedKeyPath: string | undefined;

    if (typeof values["public-key"] === "string") {
      const parsedKey = await parsePublicKeyInput(
        values["public-key"],
        algorithm,
        io.cwd,
      );
      if (!parsedKey.ok) return parsedKey;
      publicKey = parsedKey.value;
    } else if (typeof values["key-file"] === "string") {
      if (algorithm === "webauthn-es256") {
        const parsedKey = await parsePublicKeyInput(
          values["key-file"],
          algorithm,
          io.cwd,
        );
        if (!parsedKey.ok) return parsedKey;
        publicKey = parsedKey.value;
      } else {
        const loaded = await loadLocalEd25519Key(
          values["key-file"],
          repo.storePaths?.keysDir ?? null,
          io.cwd,
        );
        if (!loaded.ok) return loaded;
        publicKey = useJwk
          ? loaded.value.publicKeyJwk
          : loaded.value.publicKeyBase64Url;
      }
    } else if (values["generate"] === true) {
      if (!repo.storePaths) {
        return err({
          code: "InvalidManifest",
          message: "--generate requires a local repository store (use bedstone keygen --out first for --remote)",
        });
      }
      const created = await createLocalEd25519Key(targetKeyId);
      if (!created.ok) return created;
      publicKey = useJwk
        ? created.value.key.publicKeyJwk
        : created.value.key.publicKeyBase64Url;
      pendingGeneratedKey = {
        path: join(repo.storePaths.keysDir, sanitizeKeyFileName(targetKeyId)),
        file: created.value.file,
      };
    } else {
      // Auto-resolve from .bedstone/keys/<key-id>.json if it exists
      const loaded = await loadLocalEd25519Key(
        targetKeyId,
        repo.storePaths?.keysDir ?? null,
        io.cwd,
      );
      if (!loaded.ok) {
        return err({
          code: "InvalidManifest",
          message: `No public key found for "${targetKeyId}" (pass --public-key, --key-file, --generate, or run "bedstone keygen ${targetKeyId}" first)`,
        });
      }
      publicKey = useJwk
        ? loaded.value.publicKeyJwk
        : loaded.value.publicKeyBase64Url;
    }

    const credentialId =
      typeof values["credential-id"] === "string" &&
      values["credential-id"].length > 0
        ? values["credential-id"]
        : undefined;

    const approvalScopesRaw = parseCommaOrRepeatList(values["approval-scopes"]);
    let approvalScopes: readonly string[] | undefined;
    if (approvalScopesRaw.length > 0) {
      const seenScopes = new Set<string>();
      const outScopes: string[] = [];
      for (const sc of approvalScopesRaw) {
        if (!isValidApprovalScope(sc)) {
          return err({
            code: "InvalidManifest",
            message: `Invalid approval scope "${sc}" (must match /^[a-z0-9][a-z0-9._:+-]{0,63}$/)`,
          });
        }
        if (!seenScopes.has(sc)) {
          seenScopes.add(sc);
          outScopes.push(sc);
        }
      }
      approvalScopes = outScopes;
    }

    const signerEntry: SignerEntry = {
      id: targetKeyId,
      algorithm,
      public_key: publicKey,
      ...(credentialId !== undefined ? { credential_id: credentialId } : {}),
      roles: rolesParsed.roles,
      ...(notBeforeRes.value !== undefined ? { notBefore: notBeforeRes.value } : {}),
      ...(notAfterRes.value !== undefined ? { notAfter: notAfterRes.value } : {}),
      ...(delegationAuthority !== undefined ? { delegation: delegationAuthority } : {}),
      ...(approvalScopes !== undefined ? { approvalScopes } : {}),
    };

    const nextPolicy: Policy = {
      ...parentPolicy,
      signers: {
        ...parentPolicy.signers,
        [targetKeyId]: signerEntry,
      },
    };

    const reason =
      typeof values["reason"] === "string"
        ? values["reason"]
        : `Admit signer ${targetKeyId} [${rolesParsed.roles.join(",")}]`;

    const unsigned: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: state.bedstoneId,
      ref,
      parents: [parentDigest],
      policy_ref: parentPolicyDigest,
      signed_at: signedAtRes.value ?? io.now(),
      policy: nextPolicy,
      reason,
    };

    const committed = await signAndCommitArtifact({
      unsigned,
      keySpecs: parseCommaOrRepeatList(values["key"]),
      signatureFiles: parseStringList(values["signature-file"]),
      repo,
      globals,
      io,
    });
    if (!committed.ok) return committed;

    if (pendingGeneratedKey) {
      const saved = await saveLocalEd25519Key(
        pendingGeneratedKey.path,
        pendingGeneratedKey.file,
        { force: false },
      );
      if (!saved.ok) return saved;
      generatedKeyPath = saved.value;
    }

    const data = {
      bedstoneId: state.bedstoneId,
      digest: committed.value.digest,
      ref,
      admittedKeyId: targetKeyId,
      publicKey,
      roles: rolesParsed.roles,
      ...(delegationAuthority !== undefined ? { delegation: delegationAuthority } : {}),
      ...(approvalScopes !== undefined ? { approvalScopes } : {}),
      ...(generatedKeyPath ? { keyPath: generatedKeyPath } : {}),
      signers: committed.value.signers,
      policy: summarizePolicy(committed.value.state.activePolicy),
    };
    const human = `Admitted signer "${targetKeyId}" [${rolesParsed.roles.join(", ")}] via policy artifact ${committed.value.digest}`;
    return ok({ data, human });
  }

  if (sub === "revoke") {
    const parsed = parseCommandArgs(rest, {
      "key-id": { type: "string" },
      "revoked-at": { type: "string" },
      reason: { type: "string" },
      ref: { type: "string" },
      key: { type: "string", multiple: true },
      "signature-file": { type: "string", multiple: true },
      "signed-at": { type: "string" },
    });
    if (!parsed.ok) return parsed;
    const { values, positionals } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);

    const targetKeyId =
      typeof values["key-id"] === "string" ? values["key-id"] : positionals[0];
    if (!targetKeyId) {
      return err({
        code: "InvalidManifest",
        message: "policy revoke requires --key-id <id>",
      });
    }

    const revokedAtRes = parseIntFlag(values["revoked-at"], "revoked-at", 0);
    if (!revokedAtRes.ok) return revokedAtRes;
    const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
    if (!signedAtRes.ok) return signedAtRes;

    const repoRes = await loadRepoForWrite(globals, io);
    if (!repoRes.ok) return repoRes;
    const repo = repoRes.value;
    const state = repo.state;
    const { ref, parentDigest, parentPolicy, parentPolicyDigest } =
      resolvePolicyUpdateTarget(
        state,
        typeof values["ref"] === "string" ? values["ref"] : undefined,
      );
    const existing = parentPolicy.signers[targetKeyId];
    if (!existing) {
      return err({
        code: "BindingMismatch",
        message: `Signer "${targetKeyId}" does not exist in active policy`,
        actual: targetKeyId,
      });
    }

    const signedAt = signedAtRes.value ?? io.now();
    const nextPolicy: Policy = {
      ...parentPolicy,
      signers: {
        ...parentPolicy.signers,
        [targetKeyId]: {
          ...existing,
          revoked: true,
          revokedAt: revokedAtRes.value ?? signedAt,
        },
      },
    };

    const unsigned: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: state.bedstoneId,
      ref,
      parents: [parentDigest],
      policy_ref: parentPolicyDigest,
      signed_at: signedAt,
      policy: nextPolicy,
      reason:
        typeof values["reason"] === "string"
          ? values["reason"]
          : `Revoke signer ${targetKeyId}`,
    };

    const committed = await signAndCommitArtifact({
      unsigned,
      keySpecs: parseCommaOrRepeatList(values["key"]),
      signatureFiles: parseStringList(values["signature-file"]),
      repo,
      globals,
      io,
    });
    if (!committed.ok) return committed;

    const data = {
      bedstoneId: state.bedstoneId,
      digest: committed.value.digest,
      ref,
      revokedKeyId: targetKeyId,
      signers: committed.value.signers,
      policy: summarizePolicy(committed.value.state.activePolicy),
    };
    const human = `Revoked signer "${targetKeyId}" via policy artifact ${committed.value.digest}`;
    return ok({ data, human });
  }

  if (sub === "gates") {
    const parsed = parseCommandArgs(rest, {
      add: { type: "string" },
      remove: { type: "string", multiple: true },
      "set-json": { type: "string" },
      k: { type: "string" },
      roles: { type: "string", multiple: true },
      refs: { type: "string", multiple: true },
      "require-webauthn": { type: "boolean" },
      "device-bound-only": { type: "boolean" },
      "distinct-from-author": { type: "boolean" },
      "executor-roles": { type: "string", multiple: true },
      "clear-executor-roles": { type: "boolean" },
      reason: { type: "string" },
      ref: { type: "string" },
      key: { type: "string", multiple: true },
      "signature-file": { type: "string", multiple: true },
      "signed-at": { type: "string" },
    });
    if (!parsed.ok) return parsed;
    const { values } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);

    const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
    if (!signedAtRes.ok) return signedAtRes;
    const kRes = parseIntFlag(values["k"], "k", 1);
    if (!kRes.ok) return kRes;

    const repoRes = await loadRepoForWrite(globals, io);
    if (!repoRes.ok) return repoRes;
    const repo = repoRes.value;
    const state = repo.state;
    const { ref, parentDigest, parentPolicy, parentPolicyDigest } =
      resolvePolicyUpdateTarget(
        state,
        typeof values["ref"] === "string" ? values["ref"] : undefined,
      );

    let nextGates: ApprovalGate[] = [...(parentPolicy.approvalGates ?? [])];
    if (typeof values["set-json"] === "string") {
      let rawText = values["set-json"].trim();
      if (!rawText.startsWith("[")) {
        try {
          rawText = await readFile(resolve(io.cwd, rawText), "utf8");
        } catch (e) {
          return err({
            code: "InvalidManifest",
            message: `Failed to read --set-json file "${values["set-json"]}": ${e instanceof Error ? e.message : String(e)}`,
          });
        }
      }
      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(rawText);
      } catch {
        return err({
          code: "InvalidManifest",
          message: "--set-json must be valid JSON array of ApprovalGate objects",
        });
      }
      if (!Array.isArray(parsedJson)) {
        return err({
          code: "InvalidManifest",
          message: "--set-json must be a JSON array of ApprovalGate objects",
        });
      }
      nextGates = [];
      for (let i = 0; i < parsedJson.length; i++) {
        const gRes = validateApprovalGate(parsedJson[i], `approvalGates[${i}]`);
        if (!gRes.ok) return gRes;
        nextGates.push(gRes.value);
      }
    }

    const removeScopes = new Set(parseCommaOrRepeatList(values["remove"]));
    if (removeScopes.size > 0) {
      nextGates = nextGates.filter((g) => !removeScopes.has(g.scope));
    }

    if (typeof values["add"] === "string") {
      const addScope = values["add"];
      const rolesRaw = parseCommaOrRepeatList(values["roles"]);
      let gateRoles: readonly Role[] | undefined;
      if (rolesRaw.length > 0) {
        const rp = parseRoles(rolesRaw);
        if (!rp.ok) return err({ code: "InvalidManifest", message: rp.message });
        gateRoles = rp.roles;
      }
      const refsRaw = parseCommaOrRepeatList(values["refs"]);
      const candidateGate: ApprovalGate = {
        scope: addScope,
        k: kRes.value ?? 1,
        ...(gateRoles !== undefined ? { roles: gateRoles } : {}),
        ...(refsRaw.length > 0 ? { refs: refsRaw } : {}),
        ...(values["require-webauthn"] === true ? { requireWebAuthn: true } : {}),
        ...(values["device-bound-only"] === true ? { deviceBoundOnly: true } : {}),
        ...(values["distinct-from-author"] === true ? { distinctFromAuthor: true } : {}),
      };
      const gRes = validateApprovalGate(candidateGate, "approvalGate");
      if (!gRes.ok) return gRes;
      nextGates.push(gRes.value);
    }

    const execRolesRaw = parseCommaOrRepeatList(values["executor-roles"]);
    let nextExecRoles: readonly Role[] | undefined =
      parentPolicy.approvalGateExecutorRoles;
    if (values["clear-executor-roles"] === true) {
      nextExecRoles = undefined;
    } else if (execRolesRaw.length > 0) {
      const parsedExec = parseRoles(execRolesRaw);
      if (!parsedExec.ok) {
        return err({ code: "InvalidManifest", message: parsedExec.message });
      }
      nextExecRoles = parsedExec.roles;
    }

    const { approvalGates: _oldGates, approvalGateExecutorRoles: _oldExec, ...restParentPolicy } = parentPolicy;
    const nextPolicy: Policy = {
      ...restParentPolicy,
      ...(nextGates.length > 0 ? { approvalGates: nextGates } : {}),
      ...(nextExecRoles !== undefined ? { approvalGateExecutorRoles: nextExecRoles } : {}),
    };

    const unsigned: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: state.bedstoneId,
      ref,
      parents: [parentDigest],
      policy_ref: parentPolicyDigest,
      signed_at: signedAtRes.value ?? io.now(),
      policy: nextPolicy,
      reason:
        typeof values["reason"] === "string"
          ? values["reason"]
          : `Update approval gates (${nextGates.length} configured)`,
    };

    const committed = await signAndCommitArtifact({
      unsigned,
      keySpecs: parseCommaOrRepeatList(values["key"]),
      signatureFiles: parseStringList(values["signature-file"]),
      repo,
      globals,
      io,
    });
    if (!committed.ok) return committed;

    const data = {
      bedstoneId: state.bedstoneId,
      digest: committed.value.digest,
      ref,
      signers: committed.value.signers,
      policy: summarizePolicy(committed.value.state.activePolicy),
    };
    const human = `Updated approval gates (${nextGates.length} configured) via ${committed.value.digest}`;
    return ok({ data, human });
  }

  // quorum
  const parsed = parseCommandArgs(rest, {
    k: { type: "string" },
    "policy-k": { type: "string" },
    "distinct-from-author": { type: "string" },
    "device-bound-only": { type: "string" },
    "emergency-revocation-k": { type: "string" },
    "emergency-revocation-roles": { type: "string", multiple: true },
    "executor-roles": { type: "string", multiple: true },
    reason: { type: "string" },
    ref: { type: "string" },
    key: { type: "string", multiple: true },
    "signature-file": { type: "string", multiple: true },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;
  const { values } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const kRes = parseIntFlag(values["k"], "k", 1);
  if (!kRes.ok) return kRes;
  const policyKRes = parseIntFlag(values["policy-k"], "policy-k", 1);
  if (!policyKRes.ok) return policyKRes;
  const emergKRes = parseIntFlag(
    values["emergency-revocation-k"],
    "emergency-revocation-k",
    1,
  );
  if (!emergKRes.ok) return emergKRes;
  const emergRolesRaw = parseCommaOrRepeatList(
    values["emergency-revocation-roles"],
  );
  let emergRoles: readonly Role[] | undefined;
  if (emergRolesRaw.length > 0) {
    const parsedEmergRoles = parseRoles(emergRolesRaw);
    if (!parsedEmergRoles.ok) {
      return err({ code: "InvalidManifest", message: parsedEmergRoles.message });
    }
    emergRoles = parsedEmergRoles.roles;
  }
  const execRolesRaw = parseCommaOrRepeatList(values["executor-roles"]);
  let execRoles: readonly Role[] | undefined;
  if (execRolesRaw.length > 0) {
    const parsedExec = parseRoles(execRolesRaw);
    if (!parsedExec.ok) {
      return err({ code: "InvalidManifest", message: parsedExec.message });
    }
    execRoles = parsedExec.roles;
  }
  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;

  const repoRes = await loadRepoForWrite(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;
  const { ref, parentDigest, parentPolicy, parentPolicyDigest } =
    resolvePolicyUpdateTarget(
      state,
      typeof values["ref"] === "string" ? values["ref"] : undefined,
    );

  let emergencyRevocation: EmergencyRevocationRule | undefined =
    parentPolicy.emergencyRevocation;
  if (emergKRes.value !== undefined || emergRoles !== undefined) {
    const resolvedK = emergKRes.value ?? parentPolicy.emergencyRevocation?.k;
    const resolvedRoles =
      emergRoles ?? parentPolicy.emergencyRevocation?.roles;
    if (resolvedK === undefined || resolvedRoles === undefined) {
      return err({
        code: "InvalidManifest",
        message:
          "Configuring emergency revocation requires both --emergency-revocation-k <n> and --emergency-revocation-roles <list>",
      });
    }
    emergencyRevocation = {
      k: resolvedK,
      roles: resolvedRoles,
    };
  }

  const distinctVal =
    values["distinct-from-author"] === "true"
      ? true
      : values["distinct-from-author"] === "false"
        ? false
        : parentPolicy.promotionQuorum.distinctFromAuthor;
  const deviceBoundVal =
    values["device-bound-only"] === "true"
      ? true
      : values["device-bound-only"] === "false"
        ? false
        : parentPolicy.deviceBoundOnly;

  const nextPolicy: Policy = {
    ...parentPolicy,
    promotionQuorum: {
      ...parentPolicy.promotionQuorum,
      k: kRes.value ?? parentPolicy.promotionQuorum.k,
      ...(distinctVal !== undefined ? { distinctFromAuthor: distinctVal } : {}),
    },
    ...(policyKRes.value !== undefined
      ? {
          policyQuorum: {
            ...(parentPolicy.policyQuorum ?? {}),
            k: policyKRes.value,
          },
        }
      : {}),
    ...(emergencyRevocation !== undefined ? { emergencyRevocation } : {}),
    ...(deviceBoundVal !== undefined ? { deviceBoundOnly: deviceBoundVal } : {}),
    ...(execRoles !== undefined ? { approvalGateExecutorRoles: execRoles } : {}),
  };

  const unsigned: PolicyManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: state.bedstoneId,
    ref,
    parents: [parentDigest],
    policy_ref: parentPolicyDigest,
    signed_at: signedAtRes.value ?? io.now(),
    policy: nextPolicy,
    reason:
      typeof values["reason"] === "string"
        ? values["reason"]
        : `Update quorum policy (k=${nextPolicy.promotionQuorum.k})`,
  };

  const committed = await signAndCommitArtifact({
    unsigned,
    keySpecs: parseCommaOrRepeatList(values["key"]),
    signatureFiles: parseStringList(values["signature-file"]),
    repo,
    globals,
    io,
  });
  if (!committed.ok) return committed;

  const data = {
    bedstoneId: state.bedstoneId,
    digest: committed.value.digest,
    ref,
    signers: committed.value.signers,
    policy: summarizePolicy(committed.value.state.activePolicy),
  };
  const human = `Updated policy quorum (k=${nextPolicy.promotionQuorum.k}) via ${committed.value.digest}`;
  return ok({ data, human });
}

async function runPolicyCheckpointSubcommand(
  rest: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(rest, {
    signers: { type: "string", multiple: true },
    k: { type: "string" },
    clear: { type: "boolean" },
    reason: { type: "string" },
    ref: { type: "string" },
    key: { type: "string", multiple: true },
    "signature-file": { type: "string", multiple: true },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;
  const { values } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const clearFlag = values["clear"] === true;
  const signerIds = parseCommaOrRepeatList(values["signers"]);
  const kRes = parseIntFlag(values["k"], "k", 1);
  if (!kRes.ok) return kRes;
  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;

  if (clearFlag && (signerIds.length > 0 || kRes.value !== undefined)) {
    return err({
      code: "InvalidManifest",
      message: "policy checkpoint --clear cannot be combined with --signers or --k",
    });
  }
  if (!clearFlag && signerIds.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "policy checkpoint requires --signers <id1,id2> (or --clear)",
    });
  }

  let nextCheckpointPolicy: CheckpointPolicy | undefined;
  if (!clearFlag) {
    const validated = validateCheckpointPolicy({
      signerIds,
      ...(kRes.value !== undefined ? { k: kRes.value } : {}),
    });
    if (!validated.ok) return validated;
    nextCheckpointPolicy = validated.value;
  }

  const repoRes = await loadRepoForWrite(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;
  const { ref, parentDigest, parentPolicy, parentPolicyDigest } =
    resolvePolicyUpdateTarget(
      state,
      typeof values["ref"] === "string" ? values["ref"] : undefined,
    );

  const { checkpointPolicy: _prevCp, ...policyWithoutCp } = parentPolicy;
  const nextPolicy: Policy = {
    ...policyWithoutCp,
    ...(nextCheckpointPolicy !== undefined
      ? { checkpointPolicy: nextCheckpointPolicy }
      : {}),
  };

  const unsigned: PolicyManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: state.bedstoneId,
    ref,
    parents: [parentDigest],
    policy_ref: parentPolicyDigest,
    signed_at: signedAtRes.value ?? io.now(),
    policy: nextPolicy,
    reason:
      typeof values["reason"] === "string"
        ? values["reason"]
        : clearFlag
          ? "Clear checkpoint policy"
          : `Configure checkpoint policy (signers=${nextCheckpointPolicy!.signerIds.join(",")}, k=${nextCheckpointPolicy!.k ?? 1})`,
  };

  const committed = await signAndCommitArtifact({
    unsigned,
    keySpecs: parseCommaOrRepeatList(values["key"]),
    signatureFiles: parseStringList(values["signature-file"]),
    repo,
    globals,
    io,
  });
  if (!committed.ok) return committed;

  const data = {
    bedstoneId: state.bedstoneId,
    digest: committed.value.digest,
    ref,
    signers: committed.value.signers,
    policy: summarizePolicy(committed.value.state.activePolicy),
  };
  const human = clearFlag
    ? `Cleared checkpoint policy via ${committed.value.digest}`
    : `Updated checkpoint policy (signers=[${nextCheckpointPolicy!.signerIds.join(", ")}], k=${nextCheckpointPolicy!.k ?? 1}) via ${committed.value.digest}`;
  return ok({ data, human });
}
