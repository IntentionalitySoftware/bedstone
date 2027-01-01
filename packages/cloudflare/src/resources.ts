import { ARTIFACT_KINDS, LIMITS, type ArtifactKind, type BedstoneError } from "@bedstone/core";

const MIB = 1024 * 1024;

export type ManifestKind = ArtifactKind | "checkpoint";

/** The budgets of §21.6, under their configuration keys. `GET /resources` reports the values in force. */
export interface ResourceLimits {
  readonly maxManifestBytesByKind: Readonly<Record<ManifestKind, number>>;
  readonly maxJsonRequestBytes: number;
  readonly maxBlobRequestBytes: number;
  readonly inlineBlobMaxBytes: number;
  readonly maxTreeFiles: number;
  readonly maxPathMetadataBytes: number;
  readonly maxOpenStagesPerRepo: number;
  readonly maxOpenStagesPerSigner: number;
  readonly maxOpenStagesPerIssuer: number;
  readonly maxEphemeralRecordsPerStage: number;
  readonly defaultStageRetentionMs: number;
  readonly orphanBlobGraceMs: number;
  readonly rateWindowMs: number;
  readonly repoMaxRequestsPerWindow: number;
  readonly repoMaxWritesPerWindow: number;
  readonly repoMaxIngressBytesPerWindow: number;
  readonly signerMaxWritesPerWindow: number;
  readonly issuerMaxWritesPerWindow: number;
  readonly maxExternalUploadBytesPerWindow: number;
  readonly maxOrphanBytes: number;
  readonly maxConcurrentOperations: number;
  readonly maxInFlightBytes: number;
  readonly maxDiffChanges: number;
  readonly maxDiffJsonBytes: number;
  readonly maxDiffPatchBytes: number;
  readonly operatingStorageBudgetBytes: number;
  readonly recoveryReserveBytes: number;
  readonly maxPendingOutboxEvents: number;
  readonly deliveredOutboxRetentionMs: number;
  readonly checkpointIntervalMs: number;
}

export type ResourceLimitsConfig = Partial<Omit<ResourceLimits, "maxManifestBytesByKind">> & {
  readonly maxManifestBytesByKind?: Partial<ResourceLimits["maxManifestBytesByKind"]>;
};

export const DEFAULT_LIMITS: ResourceLimits = {
  maxManifestBytesByKind: {
    inception: LIMITS.manifestBytes,
    policy: LIMITS.manifestBytes,
    commit: LIMITS.manifestBytes,
    stage: LIMITS.manifestBytes,
    promote: LIMITS.manifestBytes,
    revocation: MIB,
    record: MIB,
    approval: 65_536,
    delegation: 65_536,
    checkpoint: MIB,
  },
  maxJsonRequestBytes: 16 * MIB,
  maxBlobRequestBytes: 32 * MIB,
  inlineBlobMaxBytes: 262_144,
  maxTreeFiles: 10_000,
  maxPathMetadataBytes: 2 * MIB,
  maxOpenStagesPerRepo: 1_000,
  maxOpenStagesPerSigner: 500,
  maxOpenStagesPerIssuer: 500,
  maxEphemeralRecordsPerStage: 1_000,
  defaultStageRetentionMs: 2_592_000_000,
  orphanBlobGraceMs: 3_600_000,
  rateWindowMs: 60_000,
  repoMaxRequestsPerWindow: 20_000,
  repoMaxWritesPerWindow: 10_000,
  repoMaxIngressBytesPerWindow: 256 * MIB,
  signerMaxWritesPerWindow: 5_000,
  issuerMaxWritesPerWindow: 5_000,
  maxExternalUploadBytesPerWindow: 256 * MIB,
  maxOrphanBytes: 512 * MIB,
  maxConcurrentOperations: 32,
  maxInFlightBytes: 48 * MIB,
  maxDiffChanges: 10_000,
  maxDiffJsonBytes: MIB,
  maxDiffPatchBytes: MIB,
  operatingStorageBudgetBytes: 8_000_000_000,
  recoveryReserveBytes: 64 * MIB,
  maxPendingOutboxEvents: 50_000,
  deliveredOutboxRetentionMs: 604_800_000,
  checkpointIntervalMs: 1_000,
};

/** The host's configuration is malformed. It refuses to run instead of falling back to defaults. */
export class HostConfigError extends Error {
  override readonly name = "HostConfigError";
}

const RANGES: Readonly<Record<string, readonly [min: number, max: number]>> = {
  inlineBlobMaxBytes: [4_096, MIB],
};

function checkInteger(name: string, value: unknown, [min, max]: readonly [number, number]): number {
  if (!Number.isSafeInteger(value) || (value as number) < min || (value as number) > max) {
    throw new HostConfigError(`BEDSTONE_RESOURCE_LIMITS.${name} must be an integer from ${min} to ${max}`);
  }
  return value as number;
}

function checkMembers(name: string, value: unknown, known: readonly string[]): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HostConfigError(`${name} must be a JSON object`);
  }
  const unknown = Object.keys(value).find((key) => !known.includes(key));
  if (unknown !== undefined) throw new HostConfigError(`${name} has an unknown key ${JSON.stringify(unknown)}`);
  return value as Record<string, unknown>;
}

/** Reads `BEDSTONE_RESOURCE_LIMITS`, a JSON object with any of the configuration keys of §21.6. */
export function resolveLimits(config: string | undefined): ResourceLimits {
  if (config === undefined || config.trim() === "") return DEFAULT_LIMITS;
  let parsed: unknown;
  try {
    parsed = JSON.parse(config);
  } catch {
    throw new HostConfigError("BEDSTONE_RESOURCE_LIMITS is not valid JSON");
  }
  const { maxManifestBytesByKind: byKind = {}, ...rest } = checkMembers(
    "BEDSTONE_RESOURCE_LIMITS",
    parsed,
    Object.keys(DEFAULT_LIMITS),
  );
  const kinds = checkMembers("BEDSTONE_RESOURCE_LIMITS.maxManifestBytesByKind", byKind, [...ARTIFACT_KINDS, "checkpoint"]);
  for (const [name, value] of Object.entries(rest)) {
    checkInteger(name, value, RANGES[name] ?? [1, Number.MAX_SAFE_INTEGER]);
  }
  for (const [kind, value] of Object.entries(kinds)) {
    checkInteger(`maxManifestBytesByKind.${kind}`, value, [1, LIMITS.manifestBytes]);
  }
  const limits = {
    ...DEFAULT_LIMITS,
    ...rest,
    maxManifestBytesByKind: { ...DEFAULT_LIMITS.maxManifestBytesByKind, ...kinds },
  } as ResourceLimits;
  if (limits.recoveryReserveBytes >= limits.operatingStorageBudgetBytes) {
    throw new HostConfigError("recoveryReserveBytes must be less than operatingStorageBudgetBytes");
  }
  return limits;
}

export type CapacityBand = "normal" | "elevated" | "constrained" | "critical";

/** Where each band begins, as a share of the storage budget, and how far usage must fall before it ends. */
const BANDS: readonly (readonly [CapacityBand, enter: number, exit: number])[] = [
  ["critical", 0.95, 0.9],
  ["constrained", 0.85, 0.8],
  ["elevated", 0.7, 0.65],
];
const SEVERITY: readonly CapacityBand[] = ["normal", "elevated", "constrained", "critical"];

/**
 * The capacity band for a database size. It has hysteresis, so usage near a boundary does not flap. Where only the
 * recovery reserve is left the band is critical whatever the share, because ordinary writes are refused from there.
 */
export function capacityBand(
  previous: CapacityBand,
  storageBytes: number,
  { operatingStorageBudgetBytes: budget, recoveryReserveBytes: reserve }: Pick<ResourceLimits, "operatingStorageBudgetBytes" | "recoveryReserveBytes">,
): CapacityBand {
  if (storageBytes >= budget - reserve) return "critical";
  const share = storageBytes / budget;
  const held = SEVERITY.indexOf(previous);
  const found = BANDS.find(([band, enter, exit]) => share >= (SEVERITY.indexOf(band) <= held ? exit : enter));
  return found?.[0] ?? "normal";
}

/** Writes that end an attack. No rate and no quota refuses them (§21.6). */
export function isContainment(kind: string): boolean {
  return kind === "revocation" || kind === "policy";
}

/**
 * How many bytes of database a write of this kind may fill up to. Ordinary writes, a delegation among them, stop where
 * the recovery reserve begins. Promotions may use three quarters of the reserve, and key containment the rest and more,
 * as long as the database itself takes it (§21.6).
 */
export function storageCeiling(kind: string, limits: ResourceLimits): number {
  const { operatingStorageBudgetBytes: budget, recoveryReserveBytes: reserve } = limits;
  if (isContainment(kind)) return Number.POSITIVE_INFINITY;
  return budget - (kind === "promote" ? Math.ceil(reserve / 4) : reserve);
}

export const capacityExceeded = (message: string): BedstoneError => ({ code: "CapacityExceeded", message });
export const payloadTooLarge = (message: string): BedstoneError => ({ code: "PayloadTooLarge", message });
export const rateLimited = (message: string, retryAfterMs: number): BedstoneError => ({
  code: "RateLimited",
  message,
  retryAfterMs: Math.max(1, Math.ceil(retryAfterMs)),
});
