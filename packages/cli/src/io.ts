import type {
  ApprovalGate,
  BedstoneError,
  CheckpointPolicy,
  DelegationAuthority,
  EmergencyRevocationRule,
  Policy,
  PolicySource,
  RepoProjection,
  Role,
  SignerPublicKey,
  VerifiedRepoState,
} from "@bedstone/core";
import { canonicalizeJcs, sha256Hex, utf8Encode } from "@bedstone/core";
import { escapeTerminalLine } from "./terminal.js";

export interface CliIo {
  readonly cwd: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly writeStdout: (chunk: string) => void;
  readonly writeStderr: (chunk: string) => void;
  readonly readStdin: () => Promise<Uint8Array>;
  readonly now: () => number;
  readonly fetch?: typeof globalThis.fetch;
}

export interface CliRunResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly json?: unknown;
}

export interface PolicySignerSummary {
  readonly id: string;
  readonly algorithm: string;
  readonly publicKey: SignerPublicKey;
  readonly roles: readonly Role[];
  readonly revoked: boolean;
  readonly notBefore?: number;
  readonly notAfter?: number;
  readonly revokedAt?: number;
  readonly delegation?: DelegationAuthority;
  readonly approvalScopes?: readonly string[];
}

export interface PolicySummary {
  readonly signerCount: number;
  readonly activeSignerCount: number;
  readonly revokedSignerCount: number;
  readonly promotionQuorum: Policy["promotionQuorum"];
  readonly policyQuorum: Policy["policyQuorum"] | null;
  readonly emergencyRevocation: EmergencyRevocationRule | null;
  readonly deviceBoundOnly: boolean;
  readonly approvalGates?: readonly ApprovalGate[];
  readonly approvalGateExecutorRoles?: readonly Role[];
  readonly policySource?: PolicySource;
  readonly checkpointPolicy?: CheckpointPolicy;
  readonly signers: readonly PolicySignerSummary[];
}

export function createProcessIo(overrides?: Partial<CliIo>): CliIo {
  return {
    cwd: overrides?.cwd ?? process.cwd(),
    env: overrides?.env ?? process.env,
    writeStdout:
      overrides?.writeStdout ??
      ((chunk: string) => {
        process.stdout.write(chunk);
      }),
    writeStderr:
      overrides?.writeStderr ??
      ((chunk: string) => {
        process.stderr.write(chunk);
      }),
    readStdin:
      overrides?.readStdin ??
      (async () => {
        const chunks: Uint8Array[] = [];
        for await (const chunk of process.stdin) {
          if (typeof chunk === "string") {
            chunks.push(utf8Encode(chunk));
          } else {
            chunks.push(new Uint8Array(chunk));
          }
        }
        const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
          merged.set(c, offset);
          offset += c.byteLength;
        }
        return merged;
      }),
    now: overrides?.now ?? (() => Date.now()),
    fetch: overrides?.fetch ?? globalThis.fetch,
  };
}

export function summarizePolicy(policy: Policy): PolicySummary {
  const sortedIds = Object.keys(policy.signers).sort();
  const signers: PolicySignerSummary[] = sortedIds.map((id) => {
    const s = policy.signers[id]!;
    const revoked = s.revoked === true || s.revokedAt !== undefined;
    return {
      id: s.id,
      algorithm: s.algorithm,
      publicKey: s.public_key,
      roles: [...s.roles],
      revoked,
      ...(s.notBefore !== undefined ? { notBefore: s.notBefore } : {}),
      ...(s.notAfter !== undefined ? { notAfter: s.notAfter } : {}),
      ...(s.revokedAt !== undefined ? { revokedAt: s.revokedAt } : {}),
      ...(s.delegation !== undefined ? { delegation: s.delegation } : {}),
      ...(s.approvalScopes !== undefined
        ? { approvalScopes: [...s.approvalScopes] }
        : {}),
    };
  });
  const revokedSignerCount = signers.filter((s) => s.revoked).length;
  return {
    signerCount: signers.length,
    activeSignerCount: signers.length - revokedSignerCount,
    revokedSignerCount,
    promotionQuorum: policy.promotionQuorum,
    policyQuorum: policy.policyQuorum ?? null,
    emergencyRevocation: policy.emergencyRevocation ?? null,
    deviceBoundOnly: policy.deviceBoundOnly === true,
    ...(policy.approvalGates !== undefined
      ? { approvalGates: policy.approvalGates }
      : {}),
    ...(policy.approvalGateExecutorRoles !== undefined
      ? { approvalGateExecutorRoles: policy.approvalGateExecutorRoles }
      : {}),
    ...(policy.policySource !== undefined
      ? { policySource: policy.policySource }
      : {}),
    ...(policy.checkpointPolicy !== undefined
      ? { checkpointPolicy: policy.checkpointPolicy }
      : {}),
    signers,
  };
}

export async function computeProjectionDigest(
  state: RepoProjection,
): Promise<string> {
  const canonicalPayload: RepoProjection = {
    bedstoneId: state.bedstoneId,
    rpId: state.rpId,
    allowedOrigins: state.allowedOrigins,
    refs: state.refs,
    trees: state.trees,
    activePolicy: state.activePolicy,
    activePolicyDigest: state.activePolicyDigest,
    policyByRef: state.policyByRef,
    policyDigestByRef: state.policyDigestByRef,
    policyAtArtifact: state.policyAtArtifact,
    policyDigestAtArtifact: state.policyDigestAtArtifact,
    stages: state.stages,
    tickets: state.tickets,
    notes: state.notes,
    alerts: state.alerts,
    approvals: state.approvals,
  };
  const jcsRes = canonicalizeJcs(canonicalPayload);
  if (!jcsRes.ok) {
    throw new Error(`Failed to canonicalize projection: ${jcsRes.error.message}`);
  }
  return sha256Hex(utf8Encode(jcsRes.value));
}

export function formatBedstoneErrorHuman(error: BedstoneError): string {
  const parts = [`Error [${error.code}]: ${error.message}`];
  if ("artifactDigest" in error && error.artifactDigest) {
    parts.push(`  artifact: ${error.artifactDigest}`);
  }
  if ("signerId" in error && error.signerId) {
    parts.push(`  signer: ${error.signerId}`);
  }
  if ("ref" in error && error.ref) {
    parts.push(`  ref: ${error.ref}`);
  }
  if ("expected" in error && error.expected !== undefined) {
    parts.push(`  expected: ${error.expected}`);
  }
  if ("actual" in error && error.actual !== undefined) {
    parts.push(`  actual: ${error.actual}`);
  }
  if (error.code === "QuorumNotMet") {
    if (error.stageDigest) {
      parts.push(`  stage: ${error.stageDigest}`);
    }
    if (error.evaluatedPolicy) {
      parts.push(`  policy: ${error.evaluatedPolicy}`);
    }
    if (error.unmetGates && error.unmetGates.length > 0) {
      for (const g of error.unmetGates) {
        parts.push(
          `  unmet_gate: ${g.scope} (${g.achieved}/${g.required}${g.distinctFromAuthor ? ", distinctFromAuthor" : ""})`,
        );
      }
    }
    if (error.nextActions && error.nextActions.length > 0) {
      for (const act of error.nextActions) {
        if (act.kind === "request_approval") {
          parts.push(`  next_action: request_approval (scope=${act.scope})`);
        } else if (act.kind === "promote") {
          parts.push(`  next_action: promote (${act.stageDigest})`);
        } else if (act.kind === "restage") {
          parts.push(`  next_action: restage (ref=${act.ref}, head=${act.head})`);
        } else if (act.kind === "collect_quorum_signatures") {
          parts.push(
            `  next_action: collect_quorum_signatures (${act.achieved}/${act.required})`,
          );
        }
      }
    }
  }
  return parts.map(escapeTerminalLine).join("\n");
}

export function getTreeAtArtifact(
  state: VerifiedRepoState,
  digest: string,
): VerifiedRepoState["trees"][string] | null {
  const entry = state.artifactByDigest[digest];
  if (!entry) {
    return null;
  }
  const treeMap: Record<string, VerifiedRepoState["trees"][string]> = {};
  for (const item of state.artifacts) {
    const a = item.artifact;
    if (a.kind === "inception") {
      treeMap[item.digest] = a.initial_tree ?? {};
    } else if (a.kind === "commit" || a.kind === "stage") {
      treeMap[item.digest] = a.tree;
    } else if (a.kind === "promote") {
      if (a.tree !== undefined) {
        treeMap[item.digest] = a.tree;
      } else {
        const st = state.stages[a.stage_digest];
        treeMap[item.digest] = st ? st.tree : (treeMap[a.parents[0]!] ?? {});
      }
    } else {
      treeMap[item.digest] = treeMap[a.parents[0]!] ?? {};
    }
    if (item.digest === digest) {
      return treeMap[item.digest] ?? {};
    }
  }
  return null;
}

export function resolveArtifactDigestPrefix(
  state: VerifiedRepoState,
  query: string,
): { ok: true; digest: string } | { ok: false; error: BedstoneError } {
  if (state.artifactByDigest[query]) {
    return { ok: true, digest: query };
  }
  if (/^[0-9a-f]{4,63}$/.test(query)) {
    const matches = state.artifacts
      .map((a) => a.digest)
      .filter((d) => d.startsWith(query));
    if (matches.length === 1) {
      return { ok: true, digest: matches[0]! };
    }
    if (matches.length > 1) {
      return {
        ok: false,
        error: {
          code: "InvalidManifest",
          message: `Ambiguous digest prefix "${query}" matches ${matches.length} artifacts`,
        },
      };
    }
  }
  return {
    ok: false,
    error: {
      code: "BindingMismatch",
      message: `Artifact digest "${query}" not found in repository`,
      actual: query,
    },
  };
}
