import { dirname, join, resolve } from "node:path";
import {
  computeDelegationCertDigest,
  DELEGATABLE_ARTIFACT_KINDS,
  err,
  FORMAT_VERSION,
  isPathPrefixWithin,
  ok,
  signDelegationCertificate,
  type BedstoneError,
  type DelegatableArtifactKind,
  type DelegationCertificateUnsigned,
  type Ed25519PublicKeyJwk,
  type Result,
} from "@bedstone/core";
import { resolveArtifactDigestPrefix, type CliIo } from "../io.js";
import {
  createLocalEd25519Key,
  loadLocalEd25519Key,
  parsePublicKeyInput,
  sanitizeKeyFileName,
  saveLocalEd25519Key,
  writeFileAtomicNoFollow,
} from "../keys.js";
import {
  loadRepoForRead,
  mergeGlobalOptions,
  parseCommaOrRepeatList,
  parseCommandArgs,
  parseIntFlag,
  parseStringList,
  resolveSigningKeys,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

const DELEGATABLE_KIND_SET = new Set<string>(DELEGATABLE_ARTIFACT_KINDS);
const RESERVED_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function parseDelegatableKinds(
  rawKinds: readonly string[],
): Result<readonly DelegatableArtifactKind[], BedstoneError> {
  if (rawKinds.length === 0) {
    return err({
      code: "InvalidManifest",
      message: `delegate issue requires --kinds <list> (subset of: ${DELEGATABLE_ARTIFACT_KINDS.join(", ")})`,
    });
  }
  const seen = new Set<string>();
  const out: DelegatableArtifactKind[] = [];
  for (const k of rawKinds) {
    if (!DELEGATABLE_KIND_SET.has(k)) {
      return err({
        code: "InvalidManifest",
        message: `Kind "${k}" is not delegatable (allowed: ${DELEGATABLE_ARTIFACT_KINDS.join(", ")})`,
      });
    }
    if (!seen.has(k)) {
      seen.add(k);
      out.push(k as DelegatableArtifactKind);
    }
  }
  return ok(out);
}

function parseClaims(
  rawClaims: readonly string[],
): Result<Record<string, string> | undefined, BedstoneError> {
  if (rawClaims.length === 0) {
    return ok(undefined);
  }
  const claims: Record<string, string> = {};
  for (const item of rawClaims) {
    const eq = item.indexOf("=");
    if (eq <= 0) {
      return err({
        code: "InvalidManifest",
        message: `Invalid --claim "${item}" (expected key=value)`,
      });
    }
    const key = item.slice(0, eq).trim();
    const val = item.slice(eq + 1);
    if (key.length === 0 || RESERVED_PROTO_KEYS.has(key)) {
      return err({
        code: "InvalidManifest",
        message: `Invalid claim key "${key}"`,
      });
    }
    Object.defineProperty(claims, key, {
      value: val,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  return ok(claims);
}

export async function runDelegateCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const first = args[0];
  let sub = "issue";
  let rest = args;
  if (first === "issue") {
    sub = "issue";
    rest = args.slice(1);
  } else if (first && !first.startsWith("-")) {
    return err({
      code: "InvalidManifest",
      message: `Unknown delegate subcommand "${first}" (expected: issue)`,
    });
  }

  if (sub !== "issue") {
    return err({
      code: "InvalidManifest",
      message: `Unknown delegate subcommand "${sub}"`,
    });
  }

  const parsed = parseCommandArgs(rest, {
    issuer: { type: "string" },
    key: { type: "string" },
    "issuer-id": { type: "string" },
    "delegate-id": { type: "string" },
    "delegate-key": { type: "string" },
    "delegate-key-out": { type: "string" },
    kinds: { type: "string", multiple: true },
    "ttl-ms": { type: "string" },
    paths: { type: "string", multiple: true },
    refs: { type: "string", multiple: true },
    "base-commits": { type: "string", multiple: true },
    "max-stage-ttl-ms": { type: "string" },
    claim: { type: "string", multiple: true },
    "policy-ref": { type: "string" },
    "issued-at": { type: "string" },
    "not-before": { type: "string" },
    out: { type: "string", short: "o" },
    force: { type: "boolean" },
    jwk: { type: "boolean" },
  });
  if (!parsed.ok) return parsed;

  const { values } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const issuerKeySpec =
    typeof values["issuer"] === "string"
      ? values["issuer"]
      : typeof values["key"] === "string"
        ? values["key"]
        : undefined;
  if (!issuerKeySpec) {
    return err({
      code: "InvalidManifest",
      message: "delegate issue requires --issuer <key-id-or-path>",
    });
  }

  const kindsRes = parseDelegatableKinds(parseCommaOrRepeatList(values["kinds"]));
  if (!kindsRes.ok) return kindsRes;

  const ttlMsRes = parseIntFlag(values["ttl-ms"], "ttl-ms", 1);
  if (!ttlMsRes.ok) return ttlMsRes;
  if (ttlMsRes.value === undefined) {
    return err({
      code: "InvalidManifest",
      message: "delegate issue requires --ttl-ms <ms>",
    });
  }
  const ttlMs = ttlMsRes.value;

  const maxStageTtlRes = parseIntFlag(
    values["max-stage-ttl-ms"],
    "max-stage-ttl-ms",
    1,
  );
  if (!maxStageTtlRes.ok) return maxStageTtlRes;

  const issuedAtRes = parseIntFlag(values["issued-at"], "issued-at", 0);
  if (!issuedAtRes.ok) return issuedAtRes;
  const notBeforeRes = parseIntFlag(values["not-before"], "not-before", 0);
  if (!notBeforeRes.ok) return notBeforeRes;

  const claimsRes = parseClaims(parseStringList(values["claim"]));
  if (!claimsRes.ok) return claimsRes;

  const pathsList = parseCommaOrRepeatList(values["paths"]);
  const refsList = parseCommaOrRepeatList(values["refs"]);
  const rawBaseCommitsList = parseCommaOrRepeatList(values["base-commits"]);

  const repoRes = await loadRepoForRead(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;

  const issuerKeysRes = await resolveSigningKeys(
    [issuerKeySpec],
    repo.storePaths,
    globals.dir,
    io.cwd,
    false,
  );
  if (!issuerKeysRes.ok) return issuerKeysRes;
  const issuerKey = issuerKeysRes.value[0]!;
  const issuerId =
    typeof values["issuer-id"] === "string" && values["issuer-id"].length > 0
      ? values["issuer-id"]
      : issuerKey.id;

  let policyRef = state.activePolicyDigest;
  if (typeof values["policy-ref"] === "string") {
    const resolved = resolveArtifactDigestPrefix(state, values["policy-ref"]);
    if (!resolved.ok) return err(resolved.error);
    const refEntry = state.artifactByDigest[resolved.digest];
    if (
      !refEntry ||
      (refEntry.artifact.kind !== "inception" &&
        refEntry.artifact.kind !== "policy")
    ) {
      return err({
        code: "BindingMismatch",
        message: `--policy-ref "${resolved.digest}" must reference an inception or policy artifact`,
        field: "policy_ref",
        actual: resolved.digest,
      });
    }
    policyRef = resolved.digest;
  }

  if (!Object.hasOwn(state.policyAtArtifact, policyRef)) {
    return err({
      code: "BindingMismatch",
      message: `No policy snapshot recorded for policy_ref "${policyRef}"`,
      field: "policy_ref",
      actual: policyRef,
    });
  }
  const governingPolicy = state.policyAtArtifact[policyRef]!;

  const baseCommitsList: string[] = [];
  const seenBaseCommits = new Set<string>();
  for (const rawBc of rawBaseCommitsList) {
    let resolvedBc = rawBc;
    if (!/^[0-9a-f]{64}$/.test(rawBc)) {
      const resolved = resolveArtifactDigestPrefix(state, rawBc);
      if (!resolved.ok) return err(resolved.error);
      resolvedBc = resolved.digest;
    }
    if (!seenBaseCommits.has(resolvedBc)) {
      seenBaseCommits.add(resolvedBc);
      baseCommitsList.push(resolvedBc);
    }
  }
  const issuerEntry = Object.hasOwn(governingPolicy.signers, issuerId)
    ? governingPolicy.signers[issuerId]
    : undefined;
  if (!issuerEntry || issuerEntry.delegation === undefined) {
    return err({
      code: "InsufficientRole",
      message: !issuerEntry
        ? `Issuer "${issuerId}" is not registered in policy "${policyRef}"`
        : `Issuer "${issuerId}" does not have delegation authority configured in policy "${policyRef}"`,
      signerId: issuerId,
    });
  }
  if (issuerEntry.revoked === true) {
    return err({
      code: "KeyRevoked",
      message: `Issuer "${issuerId}" is revoked in policy "${policyRef}"`,
      signerId: issuerId,
      ...(issuerEntry.revokedAt !== undefined
        ? { revokedAt: issuerEntry.revokedAt }
        : {}),
    });
  }

  const issuerAuth = issuerEntry.delegation;
  if (ttlMs > issuerAuth.maxTtlMs) {
    return err({
      code: "InsufficientRole",
      message: `Requested --ttl-ms (${ttlMs}) exceeds issuer maxTtlMs (${issuerAuth.maxTtlMs})`,
      signerId: issuerId,
    });
  }
  for (const k of kindsRes.value) {
    if (!issuerAuth.allowedKinds.includes(k)) {
      return err({
        code: "InsufficientRole",
        message: `Requested kind "${k}" exceeds issuer allowedKinds [${issuerAuth.allowedKinds.join(", ")}]`,
        signerId: issuerId,
      });
    }
  }
  if (issuerAuth.allowedPathPrefixes !== undefined) {
    if (pathsList.length === 0) {
      return err({
        code: "InsufficientRole",
        message: `Issuer requires --paths within [${issuerAuth.allowedPathPrefixes.join(", ")}]`,
        signerId: issuerId,
      });
    }
    for (const p of pathsList) {
      if (
        !issuerAuth.allowedPathPrefixes.some((parent) =>
          isPathPrefixWithin(p, parent),
        )
      ) {
        return err({
          code: "InsufficientRole",
          message: `Requested path prefix "${p}" exceeds issuer allowedPathPrefixes [${issuerAuth.allowedPathPrefixes.join(", ")}]`,
          signerId: issuerId,
        });
      }
    }
  }
  if (issuerAuth.allowedTargetRefs !== undefined) {
    if (refsList.length === 0) {
      return err({
        code: "InsufficientRole",
        message: `Issuer requires --refs within [${issuerAuth.allowedTargetRefs.join(", ")}]`,
        signerId: issuerId,
      });
    }
    for (const r of refsList) {
      if (!issuerAuth.allowedTargetRefs.includes(r)) {
        return err({
          code: "InsufficientRole",
          message: `Requested target ref "${r}" exceeds issuer allowedTargetRefs [${issuerAuth.allowedTargetRefs.join(", ")}]`,
          signerId: issuerId,
        });
      }
    }
  }
  if (issuerAuth.allowedBaseCommits !== undefined) {
    if (baseCommitsList.length === 0) {
      return err({
        code: "InsufficientRole",
        message: `Issuer requires --base-commits within [${issuerAuth.allowedBaseCommits.join(", ")}]`,
        signerId: issuerId,
      });
    }
    for (const bc of baseCommitsList) {
      if (!issuerAuth.allowedBaseCommits.includes(bc)) {
        return err({
          code: "InsufficientRole",
          message: `Requested base commit "${bc}" exceeds issuer allowedBaseCommits [${issuerAuth.allowedBaseCommits.join(", ")}]`,
          signerId: issuerId,
        });
      }
    }
  }
  if (issuerAuth.maxStageTtlMs !== undefined) {
    if (maxStageTtlRes.value === undefined) {
      return err({
        code: "InsufficientRole",
        message: `Issuer requires --max-stage-ttl-ms <= ${issuerAuth.maxStageTtlMs}`,
        signerId: issuerId,
      });
    }
    if (maxStageTtlRes.value > issuerAuth.maxStageTtlMs) {
      return err({
        code: "InsufficientRole",
        message: `Requested --max-stage-ttl-ms (${maxStageTtlRes.value}) exceeds issuer maxStageTtlMs (${issuerAuth.maxStageTtlMs})`,
        signerId: issuerId,
      });
    }
  }

  const delegateKeySpec =
    typeof values["delegate-key"] === "string"
      ? values["delegate-key"]
      : undefined;
  let delegateId =
    typeof values["delegate-id"] === "string" && values["delegate-id"].length > 0
      ? values["delegate-id"]
      : undefined;
  const useJwk = values["jwk"] === true;
  const force = values["force"] === true;

  let delegatePublicKey: string | Ed25519PublicKeyJwk;
  let pendingDelegateKey: {
    path: string;
    file: Parameters<typeof saveLocalEd25519Key>[1];
  } | null = null;
  let delegateKeyPath: string | undefined;

  if (delegateKeySpec === "keygen") {
    if (!delegateId) {
      return err({
        code: "InvalidManifest",
        message: "delegate issue --delegate-key keygen requires --delegate-id <id>",
      });
    }
    const created = await createLocalEd25519Key(delegateId);
    if (!created.ok) return created;
    delegatePublicKey = useJwk
      ? created.value.key.publicKeyJwk
      : created.value.key.publicKeyBase64Url;

    let keyOutPath: string;
    if (typeof values["delegate-key-out"] === "string") {
      keyOutPath = resolve(io.cwd, values["delegate-key-out"]);
    } else if (repo.storePaths) {
      keyOutPath = join(
        repo.storePaths.keysDir,
        sanitizeKeyFileName(delegateId),
      );
    } else if (typeof values["out"] === "string" && values["out"] !== "-") {
      keyOutPath = join(
        dirname(resolve(io.cwd, values["out"])),
        sanitizeKeyFileName(delegateId),
      );
    } else {
      keyOutPath = resolve(io.cwd, sanitizeKeyFileName(delegateId));
    }
    pendingDelegateKey = {
      path: keyOutPath,
      file: created.value.file,
    };
  } else if (delegateKeySpec !== undefined) {
    const loadedLocal = await loadLocalEd25519Key(
      delegateKeySpec,
      repo.storePaths?.keysDir ?? null,
      io.cwd,
    );
    if (loadedLocal.ok) {
      delegatePublicKey = useJwk
        ? loadedLocal.value.publicKeyJwk
        : loadedLocal.value.publicKeyBase64Url;
      delegateId = delegateId ?? loadedLocal.value.id;
    } else {
      const parsedPub = await parsePublicKeyInput(
        delegateKeySpec,
        "ed25519",
        io.cwd,
      );
      if (!parsedPub.ok) return parsedPub;
      delegatePublicKey = parsedPub.value as string | Ed25519PublicKeyJwk;
    }
  } else {
    if (!delegateId) {
      return err({
        code: "InvalidManifest",
        message: "delegate issue requires --delegate-id <id> and --delegate-key <pub-or-keygen>",
      });
    }
    const loadedLocal = await loadLocalEd25519Key(
      delegateId,
      repo.storePaths?.keysDir ?? null,
      io.cwd,
    );
    if (!loadedLocal.ok) {
      return err({
        code: "InvalidManifest",
        message: `No public key found for delegate "${delegateId}" (pass --delegate-key <pub-or-keygen>)`,
      });
    }
    delegatePublicKey = useJwk
      ? loadedLocal.value.publicKeyJwk
      : loadedLocal.value.publicKeyBase64Url;
  }

  if (!delegateId) {
    return err({
      code: "InvalidManifest",
      message: "delegate issue requires --delegate-id <id>",
    });
  }
  if (Object.hasOwn(governingPolicy.signers, delegateId)) {
    return err({
      code: "BindingMismatch",
      message: `delegate-id "${delegateId}" cannot match an existing registered signer in policy "${policyRef}"`,
      field: "delegate_id",
      actual: delegateId,
    });
  }

  const issuedAt = issuedAtRes.value ?? io.now();
  const notBefore = notBeforeRes.value ?? issuedAt;
  const notAfter = notBefore + ttlMs;

  if (issuerEntry.notBefore !== undefined && notBefore < issuerEntry.notBefore) {
    return err({
      code: "KeyExpired",
      message: `Delegation certificate not_before (${notBefore}) precedes issuer "${issuerId}" notBefore (${issuerEntry.notBefore})`,
      signerId: issuerId,
      timestamp: notBefore,
      notBefore: issuerEntry.notBefore,
      ...(issuerEntry.notAfter !== undefined ? { notAfter: issuerEntry.notAfter } : {}),
    });
  }
  if (issuerEntry.notAfter !== undefined && notAfter > issuerEntry.notAfter) {
    return err({
      code: "KeyExpired",
      message: `Delegation certificate not_after (${notAfter}) exceeds issuer "${issuerId}" notAfter (${issuerEntry.notAfter})`,
      signerId: issuerId,
      timestamp: notAfter,
      ...(issuerEntry.notBefore !== undefined ? { notBefore: issuerEntry.notBefore } : {}),
      notAfter: issuerEntry.notAfter,
    });
  }

  const unsignedCert: DelegationCertificateUnsigned = {
    format: FORMAT_VERSION,
    type: "delegation_cert",
    bedstone_id: state.bedstoneId,
    issuer_id: issuerId,
    policy_ref: policyRef,
    delegate_id: delegateId,
    delegate_algorithm: "ed25519",
    delegate_public_key: delegatePublicKey,
    allowed_kinds: kindsRes.value,
    ...(pathsList.length > 0 ? { allowed_path_prefixes: pathsList } : {}),
    ...(refsList.length > 0 ? { allowed_target_refs: refsList } : {}),
    ...(baseCommitsList.length > 0
      ? { allowed_base_commits: baseCommitsList }
      : {}),
    ...(maxStageTtlRes.value !== undefined
      ? { max_stage_ttl_ms: maxStageTtlRes.value }
      : {}),
    issued_at: issuedAt,
    not_before: notBefore,
    not_after: notAfter,
    ...(claimsRes.value !== undefined ? { claims: claimsRes.value } : {}),
  };

  const signedCertRes = await signDelegationCertificate(
    issuerKey.privateKey,
    unsignedCert,
  );
  if (!signedCertRes.ok) return signedCertRes;
  const cert = signedCertRes.value;

  const certDigestRes = await computeDelegationCertDigest(cert);
  if (!certDigestRes.ok) return certDigestRes;
  const certDigest = certDigestRes.value;

  if (pendingDelegateKey) {
    const savedKey = await saveLocalEd25519Key(
      pendingDelegateKey.path,
      pendingDelegateKey.file,
      { force },
    );
    if (!savedKey.ok) return savedKey;
    delegateKeyPath = savedKey.value;
  }

  let outPath: string | undefined;
  if (typeof values["out"] === "string" && values["out"] !== "-") {
    const written = await writeFileAtomicNoFollow(
      resolve(io.cwd, values["out"]),
      JSON.stringify(cert, null, 2) + "\n",
      { mode: 0o644, label: "delegation certificate" },
    );
    if (!written.ok) return written;
    outPath = written.value;
  }

  const data = {
    bedstoneId: state.bedstoneId,
    certDigest,
    issuerId,
    delegateId,
    policyRef,
    allowedKinds: cert.allowed_kinds,
    ...(cert.allowed_path_prefixes
      ? { allowedPathPrefixes: cert.allowed_path_prefixes }
      : {}),
    ...(cert.allowed_target_refs
      ? { allowedTargetRefs: cert.allowed_target_refs }
      : {}),
    ...(cert.allowed_base_commits
      ? { allowedBaseCommits: cert.allowed_base_commits }
      : {}),
    ...(cert.max_stage_ttl_ms !== undefined
      ? { maxStageTtlMs: cert.max_stage_ttl_ms }
      : {}),
    issuedAt: cert.issued_at,
    notBefore: cert.not_before,
    notAfter: cert.not_after,
    ...(cert.claims ? { claims: cert.claims } : {}),
    ...(outPath ? { out: outPath } : {}),
    ...(delegateKeyPath ? { delegateKeyPath } : {}),
    certificate: cert,
  };

  const human = [
    `Issued delegation certificate ${certDigest}`,
    `  issuer:   ${issuerId}`,
    `  delegate: ${delegateId}`,
    `  kinds:    ${cert.allowed_kinds.join(", ")}`,
    `  window:   [${cert.not_before}, ${cert.not_after}] (ttl=${ttlMs}ms)`,
    ...(cert.allowed_path_prefixes
      ? [`  paths:    ${cert.allowed_path_prefixes.join(", ")}`]
      : []),
    ...(cert.allowed_target_refs
      ? [`  refs:     ${cert.allowed_target_refs.join(", ")}`]
      : []),
    ...(cert.allowed_base_commits
      ? [`  bases:    ${cert.allowed_base_commits.join(", ")}`]
      : []),
    ...(cert.max_stage_ttl_ms !== undefined
      ? [`  stageTtl: ${cert.max_stage_ttl_ms}ms`]
      : []),
    ...(outPath ? [`  out:      ${outPath}`] : []),
    ...(delegateKeyPath ? [`  key:      ${delegateKeyPath}`] : []),
  ].join("\n");

  return ok({ data, human });
}
