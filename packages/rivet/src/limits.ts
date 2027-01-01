import { ARTIFACT_KINDS, LIMITS, type ArtifactKind } from "@bedstone/core";

const KIB = 1024;
const MIB = 1024 * KIB;

export type BudgetedKind = ArtifactKind | "checkpoint";

/** The configuration keys of §21.6 that are plain numbers, with their defaults. */
const DEFAULT_BUDGETS = {
  maxJsonRequestBytes: 16 * MIB,
  maxBlobRequestBytes: 32 * MIB,
  inlineBlobMaxBytes: 256 * KIB,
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
} as const;

/** Settings of this host alone. They are not budgets, so `GET /resources` does not list them. */
const DEFAULT_TIMEOUTS = {
  /** Longest pause between two pieces of a request body. */
  bodyIdleTimeoutMs: 10_000,
  /** Longest time a whole request body may take to arrive, and one line of a bundle to be read. */
  bodyReadTimeoutMs: 120_000,
  telemetryWindowSeconds: 900,
  maxTelemetryWindows: 96,
} as const;

const DEFAULT_MANIFEST_BYTES: Readonly<Record<BudgetedKind, number>> = {
  inception: LIMITS.manifestBytes,
  policy: LIMITS.manifestBytes,
  commit: LIMITS.manifestBytes,
  stage: LIMITS.manifestBytes,
  promote: LIMITS.manifestBytes,
  revocation: MIB,
  record: MIB,
  approval: 64 * KIB,
  delegation: 64 * KIB,
  checkpoint: MIB,
};

type NumericKey = keyof typeof DEFAULT_BUDGETS | keyof typeof DEFAULT_TIMEOUTS;
type Numbers<K extends string> = { readonly [Name in K]: number };

/** The budgets in force, as `GET /resources` reports them (§21.6). */
export type Budgets = Numbers<keyof typeof DEFAULT_BUDGETS> & {
  readonly maxManifestBytesByKind: Readonly<Record<BudgetedKind, number>>;
};

export interface Limits {
  readonly budgets: Budgets;
  readonly timeouts: Numbers<keyof typeof DEFAULT_TIMEOUTS>;
}

/** Overrides of the host budgets of §21.6, by their configuration keys. */
export type ResourceLimits = Partial<Numbers<NumericKey>> & {
  readonly maxManifestBytesByKind?: Partial<Readonly<Record<BudgetedKind, number>>>;
};

/** A limit that cannot be read. The host never runs on a default that the operator did not choose. */
export class ResourceLimitsConfigError extends Error {
  constructor(detail: string) {
    super(`Invalid resourceLimits: ${detail}`);
    this.name = "ResourceLimitsConfigError";
  }
}

const MAY_BE_ZERO: ReadonlySet<string> = new Set([
  "maxOpenStagesPerRepo",
  "maxOpenStagesPerSigner",
  "maxOpenStagesPerIssuer",
  "maxEphemeralRecordsPerStage",
  "orphanBlobGraceMs",
  "maxExternalUploadBytesPerWindow",
  "maxOrphanBytes",
  "recoveryReserveBytes",
  "maxPendingOutboxEvents",
  "deliveredOutboxRetentionMs",
  "checkpointIntervalMs",
]);

const MAXIMUM: Readonly<Record<string, number>> = { inlineBlobMaxBytes: MIB };
const MINIMUM: Readonly<Record<string, number>> = { inlineBlobMaxBytes: 4 * KIB };

function readNumber(name: string, value: unknown, max = Number.MAX_SAFE_INTEGER): number {
  const min = MINIMUM[name] ?? (MAY_BE_ZERO.has(name) ? 0 : 1);
  if (!Number.isSafeInteger(value) || (value as number) < min || (value as number) > max) {
    throw new ResourceLimitsConfigError(`"${name}" must be an integer from ${min} to ${max}`);
  }
  return value as number;
}

function readNumbers<K extends string>(defaults: Readonly<Record<K, number>>, given: Readonly<Record<string, unknown>>): Numbers<K> {
  const names = Object.keys(defaults) as K[];
  return Object.fromEntries(
    names.map((name) => [name, given[name] === undefined ? defaults[name] : readNumber(name, given[name], MAXIMUM[name])]),
  ) as Numbers<K>;
}

/** Applies defaults. Anything misspelled or out of range throws instead of being ignored. */
export function resolveLimits(given: ResourceLimits = {}): Limits {
  const values = { ...given } as Record<string, unknown>;
  const byKind = (values["maxManifestBytesByKind"] ?? {}) as Record<string, unknown>;
  for (const name of Object.keys(values)) {
    if (name !== "maxManifestBytesByKind" && !Object.hasOwn(DEFAULT_BUDGETS, name) && !Object.hasOwn(DEFAULT_TIMEOUTS, name)) {
      throw new ResourceLimitsConfigError(`unknown key "${name}"`);
    }
  }
  for (const kind of Object.keys(byKind)) {
    if (kind !== "checkpoint" && !(ARTIFACT_KINDS as readonly string[]).includes(kind)) {
      throw new ResourceLimitsConfigError(`unknown key "maxManifestBytesByKind.${kind}"`);
    }
  }
  const numbers = readNumbers(DEFAULT_BUDGETS, values);
  return {
    budgets: {
      ...numbers,
      // A small budget would otherwise be all reserve.
      recoveryReserveBytes:
        values["recoveryReserveBytes"] === undefined
          ? Math.min(numbers.recoveryReserveBytes, Math.floor(numbers.operatingStorageBudgetBytes / 20))
          : numbers.recoveryReserveBytes,
      maxManifestBytesByKind: Object.fromEntries(
        Object.entries(DEFAULT_MANIFEST_BYTES).map(([kind, bytes]) => [
          kind,
          byKind[kind] === undefined ? bytes : readNumber(`maxManifestBytesByKind.${kind}`, byKind[kind], LIMITS.manifestBytes),
        ]),
      ) as Record<BudgetedKind, number>,
    },
    timeouts: readNumbers(DEFAULT_TIMEOUTS, values),
  };
}

export type CapacityBand = "normal" | "elevated" | "constrained" | "critical";

const BANDS = [
  { band: "critical", enter: 0.95, exit: 0.9 },
  { band: "constrained", enter: 0.85, exit: 0.8 },
  { band: "elevated", enter: 0.7, exit: 0.65 },
] as const;
const SEVERITY: readonly CapacityBand[] = ["normal", "elevated", "constrained", "critical"];

/**
 * How full the database is. A band is left at a lower size than it is entered, so that it does not flap. Where only the
 * recovery reserve is left the band is critical whatever the share, because ordinary writes are refused from there.
 */
export function capacityBand(previous: CapacityBand, storageBytes: number, budgets: Budgets): CapacityBand {
  const { operatingStorageBudgetBytes: budget, recoveryReserveBytes: reserve } = budgets;
  if (storageBytes >= budget - reserve) return "critical";
  const used = storageBytes / budget;
  const found = BANDS.find(({ band, enter, exit }) =>
    used >= (SEVERITY.indexOf(previous) >= SEVERITY.indexOf(band) ? exit : enter));
  return found?.band ?? "normal";
}

/** Artifacts that no rate and no quota may refuse, because they are how a repository stops an attacker (§21.6). */
export function isGovernance(kind: ArtifactKind): boolean {
  return kind === "policy" || kind === "revocation";
}

/**
 * The database size a write of this kind may reach. Ordinary writes stop where the recovery reserve begins, and
 * promotions may use three quarters of it. No budget stops governance: it is taken as long as the database itself takes
 * it (§21.6).
 */
export function storageCeiling(kind: ArtifactKind | "blob", budgets: Budgets): number {
  const { operatingStorageBudgetBytes: budget, recoveryReserveBytes: reserve } = budgets;
  if (kind !== "blob" && isGovernance(kind)) return Number.POSITIVE_INFINITY;
  return budget - (kind === "promote" ? Math.ceil(reserve / 4) : reserve);
}
