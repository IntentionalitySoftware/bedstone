import type { SqlExecutor } from "./sql.js";
import type {
  BedstoneHostError,
  CapacityBand,
  ResolvedBedstoneResourceLimits,
} from "./resources.js";
import type { ReadRequest } from "./types.js";

export const TELEMETRY_REFUSAL_CATEGORIES = [
  "PayloadTooLarge",
  "RateLimited",
  "CapacityExceeded",
  "AuthFailed",
  "ProtocolRejected",
] as const;

export type TelemetryRefusalCategory =
  (typeof TELEMETRY_REFUSAL_CATEGORIES)[number];

export const TELEMETRY_THRESHOLD_TRIGGERS = [
  "verified_submissions",
  "distinct_signers",
  "admitted_stages",
  "proposal_group_stages",
  "rate_limited",
  "pre_auth_refusals",
] as const;

export type TelemetryThresholdTrigger =
  (typeof TELEMETRY_THRESHOLD_TRIGGERS)[number];

export interface ProposalActivityGroup {
  readonly targetRef: string | null;
  readonly baseCommit: string;
  readonly policyDigest: string;
  readonly treeDigest: string;
  readonly admittedStages: number;
  readonly distinctSigners: number;
  readonly distinctIssuers: number;
  readonly exactRetries: number;
  readonly firstSeenAt: number;
  readonly lastSeenAt: number;
  readonly partial: boolean;
}

export interface ProposalActivityResponse {
  readonly type: "proposal_activity";
  readonly bedstoneId: string | null;
  readonly windowStartMs: number;
  readonly windowEndMs: number;
  readonly windowSeconds: number;
  readonly scope: "repository";
  readonly verifiedSubmissions: number;
  readonly distinctSigners: number;
  readonly distinctIssuers: number;
  readonly distinctProposedTrees: number;
  readonly admittedStages: number;
  readonly exactRetries: number;
  readonly bytesIngested: number;
  readonly capacityBand: CapacityBand;
  readonly rateLimited: number;
  readonly preAuthRefusals: number;
  readonly refusalsByCategory: Readonly<
    Partial<Record<TelemetryRefusalCategory, number>>
  >;
  readonly outboxPending: number;
  readonly outboxDelivered: number;
  readonly tombstoneCount: number;
  readonly partial: boolean;
  readonly proposalGroups: readonly ProposalActivityGroup[];
}

export interface GetProposalActivityRequest extends ReadRequest {
  /** Requested aggregation window in seconds (defaults to configured telemetryWindowSeconds, default 900). */
  readonly windowSeconds?: number;
  /** Optional inclusive lower timestamp bound in epoch ms for rolling up retained buckets. */
  readonly sinceMs?: number;
  /** Optional maximum number of proposalGroups returned (sorted by admittedStages DESC). */
  readonly limit?: number;
}

export interface PurgeTelemetryResult {
  readonly purgedWindows: number;
  readonly purgedAt: number;
}

export interface TelemetryThresholdConfig {
  /** Fire when verifiedSubmissions in a window reaches or exceeds this count. */
  readonly minVerifiedSubmissions?: number;
  /** Fire when distinctSigners in a window reaches or exceeds this count. */
  readonly minDistinctSigners?: number;
  /** Fire when admittedStages in a window reaches or exceeds this count. */
  readonly minAdmittedStages?: number;
  /** Fire when any single proposal group's admittedStages in a window reaches or exceeds this count. */
  readonly minProposalGroupStages?: number;
  /** Fire when rateLimited refusals in a window reaches or exceeds this count. */
  readonly minRateLimited?: number;
  /** Fire when preAuthRefusals in a window reaches or exceeds this count. */
  readonly minPreAuthRefusals?: number;
  /** Optional minimum cooldown in ms between repeated notifications within the same window. */
  readonly cooldownMs?: number;
  /** Maximum total notifications emitted per window (default: 1). */
  readonly maxNotificationsPerWindow?: number;
}

export interface TelemetryThresholdNotification {
  readonly trigger: TelemetryThresholdTrigger;
  readonly windowStartMs: number;
  readonly windowEndMs: number;
  readonly activity: ProposalActivityResponse;
  readonly triggeredAt: number;
}

export type TelemetryThresholdCallback = (
  notification: TelemetryThresholdNotification,
) => Promise<void> | void;

export interface TelemetryThresholdHook {
  readonly thresholds: TelemetryThresholdConfig;
  readonly onTelemetryThreshold: TelemetryThresholdCallback;
}

export interface TelemetryWindowBounds {
  readonly windowStartMs: number;
  readonly windowEndMs: number;
  readonly windowSeconds: number;
}

export interface TelemetryProposalGroupIdentity {
  readonly targetRef: string | null;
  readonly baseCommit: string;
  readonly policyDigest: string;
  readonly treeDigest: string;
}

type TelemetryWindowRow = {
  readonly window_start_ms: number;
  readonly window_end_ms: number;
  readonly window_seconds: number;
  readonly verified_submissions: number;
  readonly admitted_stages: number;
  readonly exact_retries: number;
  readonly bytes_ingested: number;
  readonly rate_limited: number;
  readonly pre_auth_refusals: number;
  readonly refusals_payload_too_large: number;
  readonly refusals_rate_limited: number;
  readonly refusals_capacity_exceeded: number;
  readonly refusals_auth_failed: number;
  readonly refusals_protocol_rejected: number;
  readonly tracked_signers_count: number;
  readonly tracked_issuers_count: number;
  readonly tracked_groups_count: number;
  readonly tracked_group_signers_count: number;
  readonly tracked_group_issuers_count: number;
  readonly partial: number;
  readonly updated_at: number;
};

type TelemetryGroupRow = {
  readonly group_key: string;
  readonly target_ref: string | null;
  readonly base_commit: string;
  readonly policy_digest: string;
  readonly tree_digest: string;
  readonly admitted_stages: number;
  readonly distinct_signers_count: number;
  readonly distinct_issuers_count: number;
  readonly exact_retries: number;
  readonly partial: number;
  readonly first_seen_at: number;
  readonly last_seen_at: number;
};

export function computeTelemetryWindowBounds(
  nowMs: number,
  windowSeconds: number,
): TelemetryWindowBounds {
  const safeSeconds = Math.max(1, Math.trunc(windowSeconds));
  const safeNow = Math.max(0, Math.trunc(nowMs));
  const windowMs = safeSeconds * 1000;
  const windowStartMs = Math.floor(safeNow / windowMs) * windowMs;
  return {
    windowStartMs,
    windowEndMs: windowStartMs + windowMs,
    windowSeconds: safeSeconds,
  };
}

export function formatProposalGroupKey(
  group: TelemetryProposalGroupIdentity,
): string {
  const refPart =
    group.targetRef === null ? "\u0000" : `1:${group.targetRef}`;
  return `${refPart}\u0000${group.baseCommit}\u0000${group.policyDigest}\u0000${group.treeDigest}`;
}

export function classifyTelemetryRefusal(
  error: BedstoneHostError,
): TelemetryRefusalCategory {
  switch (error.code) {
    case "PayloadTooLarge":
      return "PayloadTooLarge";
    case "RateLimited":
      return "RateLimited";
    case "CapacityExceeded":
      return "CapacityExceeded";
    default:
      return "ProtocolRejected";
  }
}

function refusalColumnForCategory(category: TelemetryRefusalCategory): string {
  switch (category) {
    case "PayloadTooLarge":
      return "refusals_payload_too_large";
    case "RateLimited":
      return "refusals_rate_limited";
    case "CapacityExceeded":
      return "refusals_capacity_exceeded";
    case "AuthFailed":
      return "refusals_auth_failed";
    case "ProtocolRejected":
      return "refusals_protocol_rejected";
  }
}

async function deleteTelemetryBefore(
  sql: SqlExecutor,
  cutoffStartMs: number,
): Promise<number> {
  const expiredCount =
    (await sql
      .exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM telemetry_windows WHERE window_start_ms < ?",
        cutoffStartMs,
      ))[0]?.cnt ?? 0;
  if (expiredCount === 0) return 0;
  await sql.exec(
    "DELETE FROM telemetry_group_actors WHERE window_start_ms < ?",
    cutoffStartMs,
  );
  await sql.exec(
    "DELETE FROM telemetry_proposal_groups WHERE window_start_ms < ?",
    cutoffStartMs,
  );
  await sql.exec(
    "DELETE FROM telemetry_window_issuers WHERE window_start_ms < ?",
    cutoffStartMs,
  );
  await sql.exec(
    "DELETE FROM telemetry_window_signers WHERE window_start_ms < ?",
    cutoffStartMs,
  );
  await sql.exec(
    "DELETE FROM telemetry_windows WHERE window_start_ms < ?",
    cutoffStartMs,
  );
  return expiredCount;
}

/**
 * Pure-DELETE bounded expiry pruning for telemetry windows.
 * Enforces both the time-horizon expiry and the strict maxTelemetryWindows row cap.
 */
export async function pruneExpiredTelemetry(
  sql: SqlExecutor,
  nowMs: number,
  limits: ResolvedBedstoneResourceLimits,
): Promise<number> {
  const bounds = computeTelemetryWindowBounds(
    nowMs,
    limits.telemetryWindowSeconds,
  );
  const windowMs = bounds.windowSeconds * 1000;
  const minRetainedStartMs = Math.max(
    0,
    bounds.windowStartMs - (limits.maxTelemetryWindows - 1) * windowMs,
  );
  let deleted = await deleteTelemetryBefore(sql, minRetainedStartMs);

  const oldestKept = (await sql
    .exec<{ window_start_ms: number }>(
      "SELECT window_start_ms FROM telemetry_windows ORDER BY window_start_ms DESC LIMIT 1 OFFSET ?",
      Math.max(0, limits.maxTelemetryWindows - 1),
    ))[0];
  if (oldestKept !== undefined) {
    deleted += (await deleteTelemetryBefore(sql, oldestKept.window_start_ms));
  }
  return deleted;
}

async function getOrCreateWindow(
  sql: SqlExecutor,
  nowMs: number,
  limits: ResolvedBedstoneResourceLimits,
  allowInsert: boolean,
): Promise<{
  readonly bounds: TelemetryWindowBounds;
  readonly row: {
    tracked_signers_count: number;
    tracked_issuers_count: number;
    tracked_groups_count: number;
    tracked_group_signers_count: number;
    tracked_group_issuers_count: number;
    partial: number;
  } | null;
}> {
  const bounds = computeTelemetryWindowBounds(
    nowMs,
    limits.telemetryWindowSeconds,
  );
  const existing = (await sql
    .exec<{
      tracked_signers_count: number;
      tracked_issuers_count: number;
      tracked_groups_count: number;
      tracked_group_signers_count: number;
      tracked_group_issuers_count: number;
      partial: number;
    }>(
      "SELECT tracked_signers_count, tracked_issuers_count, tracked_groups_count, tracked_group_signers_count, tracked_group_issuers_count, partial FROM telemetry_windows WHERE window_start_ms = ? LIMIT 1",
      bounds.windowStartMs,
    ))[0];
  if (existing !== undefined) {
    return { bounds, row: { ...existing } };
  }
  if (!allowInsert) {
    return { bounds, row: null };
  }
  await sql.exec(
    "INSERT INTO telemetry_windows (window_start_ms, window_end_ms, window_seconds, updated_at) VALUES (?, ?, ?, ?)",
    bounds.windowStartMs,
    bounds.windowEndMs,
    bounds.windowSeconds,
    Math.trunc(nowMs),
  );
  await pruneExpiredTelemetry(sql, nowMs, limits);
  return {
    bounds,
    row: {
      tracked_signers_count: 0,
      tracked_issuers_count: 0,
      tracked_groups_count: 0,
      tracked_group_signers_count: 0,
      tracked_group_issuers_count: 0,
      partial: 0,
    },
  };
}

export async function recordTelemetryRefusal(
  sql: SqlExecutor,
  params: {
    readonly nowMs: number;
    readonly limits: ResolvedBedstoneResourceLimits;
    readonly capacityBand: CapacityBand;
    readonly category: TelemetryRefusalCategory;
    readonly preAuth: boolean;
    readonly count: number;
  },
): Promise<{
  readonly windowStartMs: number;
  readonly windowEndMs: number;
  readonly skippedUnderCritical: boolean;
}> {
  const isCritical = params.capacityBand === "critical";
  const { bounds, row } = await getOrCreateWindow(
    sql,
    params.nowMs,
    params.limits,
    !isCritical,
  );
  if (row === null) {
    return {
      windowStartMs: bounds.windowStartMs,
      windowEndMs: bounds.windowEndMs,
      skippedUnderCritical: true,
    };
  }
  const col = refusalColumnForCategory(params.category);
  const rateInc = params.category === "RateLimited" ? params.count : 0;
  const preAuthInc = params.preAuth ? params.count : 0;
  await sql.exec(
    `UPDATE telemetry_windows
     SET rate_limited = rate_limited + ?,
         pre_auth_refusals = pre_auth_refusals + ?,
         ${col} = ${col} + ?,
         updated_at = ?
     WHERE window_start_ms = ?`,
    rateInc,
    preAuthInc,
    params.count,
    Math.trunc(params.nowMs),
    bounds.windowStartMs,
  );
  return {
    windowStartMs: bounds.windowStartMs,
    windowEndMs: bounds.windowEndMs,
    skippedUnderCritical: false,
  };
}

export async function recordTelemetryBlobBytes(
  sql: SqlExecutor,
  params: {
    readonly nowMs: number;
    readonly limits: ResolvedBedstoneResourceLimits;
    readonly capacityBand: CapacityBand;
    readonly bytes: number;
  },
): Promise<{
  readonly windowStartMs: number;
  readonly windowEndMs: number;
  readonly skippedUnderCritical: boolean;
}> {
  const isCritical = params.capacityBand === "critical";
  const { bounds, row } = await getOrCreateWindow(
    sql,
    params.nowMs,
    params.limits,
    !isCritical,
  );
  if (row === null) {
    return {
      windowStartMs: bounds.windowStartMs,
      windowEndMs: bounds.windowEndMs,
      skippedUnderCritical: true,
    };
  }
  await sql.exec(
    "UPDATE telemetry_windows SET bytes_ingested = bytes_ingested + ?, updated_at = ? WHERE window_start_ms = ?",
    Math.max(0, Math.trunc(params.bytes)),
    Math.trunc(params.nowMs),
    bounds.windowStartMs,
  );
  return {
    windowStartMs: bounds.windowStartMs,
    windowEndMs: bounds.windowEndMs,
    skippedUnderCritical: false,
  };
}

export async function recordTelemetryNonStageExactRetry(
  sql: SqlExecutor,
  params: {
    readonly nowMs: number;
    readonly limits: ResolvedBedstoneResourceLimits;
    readonly capacityBand: CapacityBand;
    readonly bytesIngested: number;
  },
): Promise<{
  readonly windowStartMs: number;
  readonly windowEndMs: number;
  readonly skippedUnderCritical: boolean;
}> {
  const isCritical = params.capacityBand === "critical";
  const { bounds, row } = await getOrCreateWindow(
    sql,
    params.nowMs,
    params.limits,
    !isCritical,
  );
  if (row === null) {
    return {
      windowStartMs: bounds.windowStartMs,
      windowEndMs: bounds.windowEndMs,
      skippedUnderCritical: true,
    };
  }
  await sql.exec(
    "UPDATE telemetry_windows SET exact_retries = exact_retries + 1, bytes_ingested = bytes_ingested + ?, updated_at = ? WHERE window_start_ms = ?",
    Math.max(0, Math.trunc(params.bytesIngested)),
    Math.trunc(params.nowMs),
    bounds.windowStartMs,
  );
  return {
    windowStartMs: bounds.windowStartMs,
    windowEndMs: bounds.windowEndMs,
    skippedUnderCritical: false,
  };
}

export async function recordTelemetryStageEvent(
  sql: SqlExecutor,
  params: {
    readonly nowMs: number;
    readonly limits: ResolvedBedstoneResourceLimits;
    readonly capacityBand: CapacityBand;
    readonly verifiedSigners: readonly string[];
    readonly issuerId?: string;
    readonly bytesIngested: number;
    readonly outcome: "admitted" | "exact_retry" | "refused";
    readonly refusalCategory?: TelemetryRefusalCategory;
    readonly group?: TelemetryProposalGroupIdentity;
  },
): Promise<{
  readonly windowStartMs: number;
  readonly windowEndMs: number;
  readonly skippedUnderCritical: boolean;
}> {
  const isCritical = params.capacityBand === "critical";
  const { bounds, row } = await getOrCreateWindow(
    sql,
    params.nowMs,
    params.limits,
    !isCritical,
  );
  if (row === null) {
    return {
      windowStartMs: bounds.windowStartMs,
      windowEndMs: bounds.windowEndMs,
      skippedUnderCritical: true,
    };
  }

  const ts = Math.trunc(params.nowMs);
  let trackedSigners = row.tracked_signers_count;
  let trackedIssuers = row.tracked_issuers_count;
  let trackedGroups = row.tracked_groups_count;
  let trackedGroupSigners = row.tracked_group_signers_count;
  let trackedGroupIssuers = row.tracked_group_issuers_count;
  let windowPartial = row.partial;

  const uniqueSigners = Array.from(new Set(params.verifiedSigners));
  const issuerId =
    params.issuerId !== undefined && params.issuerId.length > 0
      ? params.issuerId
      : undefined;

  if (isCritical) {
    // Under critical storage pressure, avoid growing cardinality tables and mark window partial.
    if (uniqueSigners.length > 0 || issuerId !== undefined || params.group !== undefined) {
      windowPartial = 1;
    }
  } else {
    for (const signerId of uniqueSigners) {
      const seen = (await sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM telemetry_window_signers WHERE window_start_ms = ? AND signer_id = ? LIMIT 1",
          bounds.windowStartMs,
          signerId,
        ))[0];
      if (seen === undefined) {
        if (trackedSigners < params.limits.maxTelemetrySignersPerWindow) {
          await sql.exec(
            "INSERT INTO telemetry_window_signers (window_start_ms, signer_id) VALUES (?, ?)",
            bounds.windowStartMs,
            signerId,
          );
          trackedSigners += 1;
        } else {
          windowPartial = 1;
        }
      }
    }

    if (issuerId !== undefined) {
      const seenIssuer = (await sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM telemetry_window_issuers WHERE window_start_ms = ? AND issuer_id = ? LIMIT 1",
          bounds.windowStartMs,
          issuerId,
        ))[0];
      if (seenIssuer === undefined) {
        if (trackedIssuers < params.limits.maxTelemetryIssuersPerWindow) {
          await sql.exec(
            "INSERT INTO telemetry_window_issuers (window_start_ms, issuer_id) VALUES (?, ?)",
            bounds.windowStartMs,
            issuerId,
          );
          trackedIssuers += 1;
        } else {
          windowPartial = 1;
        }
      }
    }

    if (
      params.group !== undefined &&
      (params.outcome === "admitted" || params.outcome === "exact_retry")
    ) {
      const groupKey = formatProposalGroupKey(params.group);
      const existingGroup = (await sql
        .exec<{
          distinct_signers_count: number;
          distinct_issuers_count: number;
          partial: number;
        }>(
          "SELECT distinct_signers_count, distinct_issuers_count, partial FROM telemetry_proposal_groups WHERE window_start_ms = ? AND group_key = ? LIMIT 1",
          bounds.windowStartMs,
          groupKey,
        ))[0];

      const groupAdmittedInc = params.outcome === "admitted" ? 1 : 0;
      const groupRetryInc = params.outcome === "exact_retry" ? 1 : 0;

      const maxGroupSignersWindow = Math.min(
        params.limits.maxTelemetrySignersPerWindow *
          params.limits.maxTelemetryProposalGroupsPerWindow,
        params.limits.maxTelemetrySignersPerWindow * 4,
      );
      const maxGroupIssuersWindow = Math.min(
        params.limits.maxTelemetryIssuersPerWindow *
          params.limits.maxTelemetryProposalGroupsPerWindow,
        params.limits.maxTelemetryIssuersPerWindow * 4,
      );

      let groupTracked = existingGroup !== undefined;
      let groupSigners = existingGroup?.distinct_signers_count ?? 0;
      let groupIssuers = existingGroup?.distinct_issuers_count ?? 0;
      let groupPartial = existingGroup?.partial ?? 0;

      if (!groupTracked) {
        if (trackedGroups < params.limits.maxTelemetryProposalGroupsPerWindow) {
          await sql.exec(
            `INSERT INTO telemetry_proposal_groups (
              window_start_ms, group_key, target_ref, base_commit, policy_digest, tree_digest,
              admitted_stages, distinct_signers_count, distinct_issuers_count, exact_retries,
              partial, first_seen_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, 0, ?, ?)`,
            bounds.windowStartMs,
            groupKey,
            params.group.targetRef,
            params.group.baseCommit,
            params.group.policyDigest,
            params.group.treeDigest,
            groupAdmittedInc,
            groupRetryInc,
            ts,
            ts,
          );
          trackedGroups += 1;
          groupTracked = true;
        } else {
          windowPartial = 1;
        }
      } else {
        await sql.exec(
          `UPDATE telemetry_proposal_groups
           SET admitted_stages = admitted_stages + ?,
               exact_retries = exact_retries + ?,
               last_seen_at = ?
           WHERE window_start_ms = ? AND group_key = ?`,
          groupAdmittedInc,
          groupRetryInc,
          ts,
          bounds.windowStartMs,
          groupKey,
        );
      }

      if (groupTracked) {
        let groupMetaChanged = false;
        for (const signerId of uniqueSigners) {
          const seen = (await sql
            .exec<{ found: number }>(
              "SELECT 1 AS found FROM telemetry_group_actors WHERE window_start_ms = ? AND group_key = ? AND actor_kind = 'signer' AND actor_id = ? LIMIT 1",
              bounds.windowStartMs,
              groupKey,
              signerId,
            ))[0];
          if (seen === undefined) {
            if (
              groupSigners < params.limits.maxTelemetrySignersPerWindow &&
              trackedGroupSigners < maxGroupSignersWindow
            ) {
              await sql.exec(
                "INSERT INTO telemetry_group_actors (window_start_ms, group_key, actor_kind, actor_id) VALUES (?, ?, 'signer', ?)",
                bounds.windowStartMs,
                groupKey,
                signerId,
              );
              groupSigners += 1;
              trackedGroupSigners += 1;
              groupMetaChanged = true;
            } else {
              groupPartial = 1;
              windowPartial = 1;
              groupMetaChanged = true;
            }
          }
        }
        if (issuerId !== undefined) {
          const seen = (await sql
            .exec<{ found: number }>(
              "SELECT 1 AS found FROM telemetry_group_actors WHERE window_start_ms = ? AND group_key = ? AND actor_kind = 'issuer' AND actor_id = ? LIMIT 1",
              bounds.windowStartMs,
              groupKey,
              issuerId,
            ))[0];
          if (seen === undefined) {
            if (
              groupIssuers < params.limits.maxTelemetryIssuersPerWindow &&
              trackedGroupIssuers < maxGroupIssuersWindow
            ) {
              await sql.exec(
                "INSERT INTO telemetry_group_actors (window_start_ms, group_key, actor_kind, actor_id) VALUES (?, ?, 'issuer', ?)",
                bounds.windowStartMs,
                groupKey,
                issuerId,
              );
              groupIssuers += 1;
              trackedGroupIssuers += 1;
              groupMetaChanged = true;
            } else {
              groupPartial = 1;
              windowPartial = 1;
              groupMetaChanged = true;
            }
          }
        }
        if (groupMetaChanged) {
          await sql.exec(
            `UPDATE telemetry_proposal_groups
             SET distinct_signers_count = ?,
                 distinct_issuers_count = ?,
                 partial = ?
             WHERE window_start_ms = ? AND group_key = ?`,
            groupSigners,
            groupIssuers,
            groupPartial,
            bounds.windowStartMs,
            groupKey,
          );
        }
      }
    }
  }

  const admittedInc = params.outcome === "admitted" ? 1 : 0;
  const retryInc = params.outcome === "exact_retry" ? 1 : 0;
  const bytesInc =
    params.outcome === "admitted" || params.outcome === "exact_retry"
      ? Math.max(0, Math.trunc(params.bytesIngested))
      : 0;
  const rateInc =
    params.outcome === "refused" && params.refusalCategory === "RateLimited"
      ? 1
      : 0;

  if (params.outcome === "refused" && params.refusalCategory !== undefined) {
    const col = refusalColumnForCategory(params.refusalCategory);
    await sql.exec(
      `UPDATE telemetry_windows
       SET verified_submissions = verified_submissions + 1,
           admitted_stages = admitted_stages + ?,
           exact_retries = exact_retries + ?,
           bytes_ingested = bytes_ingested + ?,
           rate_limited = rate_limited + ?,
           ${col} = ${col} + 1,
           tracked_signers_count = ?,
           tracked_issuers_count = ?,
           tracked_groups_count = ?,
           tracked_group_signers_count = ?,
           tracked_group_issuers_count = ?,
           partial = ?,
           updated_at = ?
       WHERE window_start_ms = ?`,
      admittedInc,
      retryInc,
      bytesInc,
      rateInc,
      trackedSigners,
      trackedIssuers,
      trackedGroups,
      trackedGroupSigners,
      trackedGroupIssuers,
      windowPartial,
      ts,
      bounds.windowStartMs,
    );
  } else {
    await sql.exec(
      `UPDATE telemetry_windows
       SET verified_submissions = verified_submissions + 1,
           admitted_stages = admitted_stages + ?,
           exact_retries = exact_retries + ?,
           bytes_ingested = bytes_ingested + ?,
           tracked_signers_count = ?,
           tracked_issuers_count = ?,
           tracked_groups_count = ?,
           tracked_group_signers_count = ?,
           tracked_group_issuers_count = ?,
           partial = ?,
           updated_at = ?
       WHERE window_start_ms = ?`,
      admittedInc,
      retryInc,
      bytesInc,
      trackedSigners,
      trackedIssuers,
      trackedGroups,
      trackedGroupSigners,
      trackedGroupIssuers,
      windowPartial,
      ts,
      bounds.windowStartMs,
    );
  }

  return {
    windowStartMs: bounds.windowStartMs,
    windowEndMs: bounds.windowEndMs,
    skippedUnderCritical: false,
  };
}

function compareStringsCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function sortProposalGroups(
  groups: ProposalActivityGroup[],
): ProposalActivityGroup[] {
  return groups.sort((a, b) => {
    if (b.admittedStages !== a.admittedStages) {
      return b.admittedStages - a.admittedStages;
    }
    if (b.lastSeenAt !== a.lastSeenAt) {
      return b.lastSeenAt - a.lastSeenAt;
    }
    const treeCmp = compareStringsCodeUnit(a.treeDigest, b.treeDigest);
    if (treeCmp !== 0) return treeCmp;
    const baseCmp = compareStringsCodeUnit(a.baseCommit, b.baseCommit);
    if (baseCmp !== 0) return baseCmp;
    const polCmp = compareStringsCodeUnit(a.policyDigest, b.policyDigest);
    if (polCmp !== 0) return polCmp;
    return compareStringsCodeUnit(a.targetRef ?? "", b.targetRef ?? "");
  });
}

export async function readProposalActivity(
  sql: SqlExecutor,
  params: {
    readonly bedstoneId: string | null;
    readonly nowMs: number;
    readonly limits: ResolvedBedstoneResourceLimits;
    readonly capacityBand: CapacityBand;
    readonly outboxPending: number;
    readonly outboxDelivered: number;
    readonly tombstoneCount: number;
    readonly windowSeconds?: number;
    readonly sinceMs?: number;
    readonly limit?: number;
    readonly inMemoryPartialWindows?: ReadonlySet<number>;
  },
): Promise<ProposalActivityResponse> {
  const bucketSeconds = params.limits.telemetryWindowSeconds;
  const bucketMs = bucketSeconds * 1000;
  const current = computeTelemetryWindowBounds(params.nowMs, bucketSeconds);

  let queryStartMs: number;
  let queryEndMs: number;
  let responseWindowSeconds: number;

  if (params.sinceMs === undefined && params.windowSeconds === undefined) {
    queryStartMs = current.windowStartMs;
    queryEndMs = current.windowEndMs;
    responseWindowSeconds = bucketSeconds;
  } else if (params.sinceMs === undefined && params.windowSeconds !== undefined) {
    responseWindowSeconds = params.windowSeconds;
    queryEndMs = current.windowEndMs;
    queryStartMs = Math.max(0, queryEndMs - responseWindowSeconds * 1000);
  } else if (params.sinceMs !== undefined && params.windowSeconds === undefined) {
    queryStartMs = params.sinceMs;
    queryEndMs = Math.max(queryStartMs + bucketMs, current.windowEndMs);
    responseWindowSeconds = Math.max(
      1,
      Math.ceil((queryEndMs - queryStartMs) / 1000),
    );
  } else {
    queryStartMs = params.sinceMs!;
    responseWindowSeconds = params.windowSeconds!;
    queryEndMs = queryStartMs + responseWindowSeconds * 1000;
  }

  const minRetainedStartMs = Math.max(
    0,
    current.windowStartMs - (params.limits.maxTelemetryWindows - 1) * bucketMs,
  );
  let partial =
    queryStartMs < minRetainedStartMs ||
    (params.windowSeconds !== undefined &&
      params.windowSeconds < bucketSeconds);

  if (params.inMemoryPartialWindows !== undefined) {
    for (const wStart of params.inMemoryPartialWindows) {
      if (wStart + bucketMs > queryStartMs && wStart < queryEndMs) {
        partial = true;
        break;
      }
    }
  }

  const matchedWindows = await sql
    .exec<TelemetryWindowRow>(
      "SELECT * FROM telemetry_windows WHERE window_end_ms > ? AND window_start_ms < ? ORDER BY window_start_ms ASC",
      queryStartMs,
      queryEndMs,
    );

  let verifiedSubmissions = 0;
  let admittedStages = 0;
  let exactRetries = 0;
  let bytesIngested = 0;
  let rateLimited = 0;
  let preAuthRefusals = 0;
  let refPayloadTooLarge = 0;
  let refRateLimited = 0;
  let refCapacityExceeded = 0;
  let refAuthFailed = 0;
  let refProtocolRejected = 0;

  for (const w of matchedWindows) {
    verifiedSubmissions += w.verified_submissions;
    admittedStages += w.admitted_stages;
    exactRetries += w.exact_retries;
    bytesIngested += w.bytes_ingested;
    rateLimited += w.rate_limited;
    preAuthRefusals += w.pre_auth_refusals;
    refPayloadTooLarge += w.refusals_payload_too_large;
    refRateLimited += w.refusals_rate_limited;
    refCapacityExceeded += w.refusals_capacity_exceeded;
    refAuthFailed += w.refusals_auth_failed;
    refProtocolRejected += w.refusals_protocol_rejected;
    if (w.partial !== 0) {
      partial = true;
    }
  }

  let distinctSigners = 0;
  let distinctIssuers = 0;
  let allGroups: ProposalActivityGroup[] = [];

  if (matchedWindows.length === 1) {
    const only = matchedWindows[0]!;
    distinctSigners = only.tracked_signers_count;
    distinctIssuers = only.tracked_issuers_count;
    const rows = await sql
      .exec<TelemetryGroupRow>(
        "SELECT group_key, target_ref, base_commit, policy_digest, tree_digest, admitted_stages, distinct_signers_count, distinct_issuers_count, exact_retries, partial, first_seen_at, last_seen_at FROM telemetry_proposal_groups WHERE window_start_ms = ?",
        only.window_start_ms,
      );
    allGroups = rows.map((r) => ({
      targetRef: r.target_ref,
      baseCommit: r.base_commit,
      policyDigest: r.policy_digest,
      treeDigest: r.tree_digest,
      admittedStages: r.admitted_stages,
      distinctSigners: r.distinct_signers_count,
      distinctIssuers: r.distinct_issuers_count,
      exactRetries: r.exact_retries,
      firstSeenAt: r.first_seen_at,
      lastSeenAt: r.last_seen_at,
      partial: r.partial !== 0,
    }));
  } else if (matchedWindows.length > 1) {
    distinctSigners =
      (await sql
        .exec<{ cnt: number }>(
          `SELECT COUNT(DISTINCT s.signer_id) AS cnt
           FROM telemetry_window_signers s
           JOIN telemetry_windows w ON w.window_start_ms = s.window_start_ms
           WHERE w.window_end_ms > ? AND w.window_start_ms < ?`,
          queryStartMs,
          queryEndMs,
        ))[0]?.cnt ?? 0;
    distinctIssuers =
      (await sql
        .exec<{ cnt: number }>(
          `SELECT COUNT(DISTINCT i.issuer_id) AS cnt
           FROM telemetry_window_issuers i
           JOIN telemetry_windows w ON w.window_start_ms = i.window_start_ms
           WHERE w.window_end_ms > ? AND w.window_start_ms < ?`,
          queryStartMs,
          queryEndMs,
        ))[0]?.cnt ?? 0;

    const groupRows = await sql
      .exec<TelemetryGroupRow>(
        `SELECT g.group_key, g.target_ref, g.base_commit, g.policy_digest, g.tree_digest,
                g.admitted_stages, g.distinct_signers_count, g.distinct_issuers_count,
                g.exact_retries, g.partial, g.first_seen_at, g.last_seen_at
         FROM telemetry_proposal_groups g
         JOIN telemetry_windows w ON w.window_start_ms = g.window_start_ms
         WHERE w.window_end_ms > ? AND w.window_start_ms < ?`,
        queryStartMs,
        queryEndMs,
      );

    const actorCountRows = await sql
      .exec<{ group_key: string; actor_kind: string; cnt: number }>(
        `SELECT a.group_key, a.actor_kind, COUNT(DISTINCT a.actor_id) AS cnt
         FROM telemetry_group_actors a
         JOIN telemetry_windows w ON w.window_start_ms = a.window_start_ms
         WHERE w.window_end_ms > ? AND w.window_start_ms < ?
         GROUP BY a.group_key, a.actor_kind`,
        queryStartMs,
        queryEndMs,
      );

    const signerCounts = new Map<string, number>();
    const issuerCounts = new Map<string, number>();
    for (const r of actorCountRows) {
      if (r.actor_kind === "signer") {
        signerCounts.set(r.group_key, r.cnt);
      } else if (r.actor_kind === "issuer") {
        issuerCounts.set(r.group_key, r.cnt);
      }
    }

    const merged = new Map<
      string,
      {
        targetRef: string | null;
        baseCommit: string;
        policyDigest: string;
        treeDigest: string;
        admittedStages: number;
        exactRetries: number;
        firstSeenAt: number;
        lastSeenAt: number;
        partial: boolean;
      }
    >();
    for (const r of groupRows) {
      const prev = merged.get(r.group_key);
      if (prev === undefined) {
        merged.set(r.group_key, {
          targetRef: r.target_ref,
          baseCommit: r.base_commit,
          policyDigest: r.policy_digest,
          treeDigest: r.tree_digest,
          admittedStages: r.admitted_stages,
          exactRetries: r.exact_retries,
          firstSeenAt: r.first_seen_at,
          lastSeenAt: r.last_seen_at,
          partial: r.partial !== 0,
        });
      } else {
        prev.admittedStages += r.admitted_stages;
        prev.exactRetries += r.exact_retries;
        if (r.first_seen_at < prev.firstSeenAt) prev.firstSeenAt = r.first_seen_at;
        if (r.last_seen_at > prev.lastSeenAt) prev.lastSeenAt = r.last_seen_at;
        if (r.partial !== 0) prev.partial = true;
      }
    }

    for (const [key, g] of merged.entries()) {
      allGroups.push({
        targetRef: g.targetRef,
        baseCommit: g.baseCommit,
        policyDigest: g.policyDigest,
        treeDigest: g.treeDigest,
        admittedStages: g.admittedStages,
        distinctSigners: signerCounts.get(key) ?? 0,
        distinctIssuers: issuerCounts.get(key) ?? 0,
        exactRetries: g.exactRetries,
        firstSeenAt: g.firstSeenAt,
        lastSeenAt: g.lastSeenAt,
        partial: g.partial,
      });
    }
  }

  const distinctTrees = new Set<string>();
  for (const g of allGroups) {
    distinctTrees.add(g.treeDigest);
  }
  const distinctProposedTrees = distinctTrees.size;

  const sortedGroups = sortProposalGroups(allGroups);
  let proposalGroups = sortedGroups;
  if (params.limit !== undefined && sortedGroups.length > params.limit) {
    proposalGroups = sortedGroups.slice(0, params.limit);
    partial = true;
  }

  const refusalsByCategory: Partial<Record<TelemetryRefusalCategory, number>> =
    {};
  if (refPayloadTooLarge > 0) {
    refusalsByCategory.PayloadTooLarge = refPayloadTooLarge;
  }
  if (refRateLimited > 0) {
    refusalsByCategory.RateLimited = refRateLimited;
  }
  if (refCapacityExceeded > 0) {
    refusalsByCategory.CapacityExceeded = refCapacityExceeded;
  }
  if (refAuthFailed > 0) {
    refusalsByCategory.AuthFailed = refAuthFailed;
  }
  if (refProtocolRejected > 0) {
    refusalsByCategory.ProtocolRejected = refProtocolRejected;
  }

  return {
    type: "proposal_activity",
    bedstoneId: params.bedstoneId,
    windowStartMs: queryStartMs,
    windowEndMs: queryEndMs,
    windowSeconds: responseWindowSeconds,
    scope: "repository",
    verifiedSubmissions,
    distinctSigners,
    distinctIssuers,
    distinctProposedTrees,
    admittedStages,
    exactRetries,
    bytesIngested,
    capacityBand: params.capacityBand,
    rateLimited,
    preAuthRefusals,
    refusalsByCategory,
    outboxPending: params.outboxPending,
    outboxDelivered: params.outboxDelivered,
    tombstoneCount: params.tombstoneCount,
    partial,
    proposalGroups,
  };
}

export async function purgeTelemetry(
  sql: SqlExecutor,
  nowMs: number,
): Promise<PurgeTelemetryResult> {
  const count =
    (await sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM telemetry_windows"))[0]?.cnt ?? 0;
  await sql.exec("DELETE FROM telemetry_group_actors");
  await sql.exec("DELETE FROM telemetry_proposal_groups");
  await sql.exec("DELETE FROM telemetry_window_issuers");
  await sql.exec("DELETE FROM telemetry_window_signers");
  await sql.exec("DELETE FROM telemetry_windows");
  return {
    purgedWindows: count,
    purgedAt: Math.trunc(nowMs),
  };
}

interface WindowThresholdState {
  count: number;
  lastNotifiedAt: number;
  readonly firedTriggers: Set<TelemetryThresholdTrigger>;
}

/**
 * Bounded per-window deduplicator & rate-limiter for optional observer threshold hooks.
 * Never writes to event_outbox or signed history, and caps memory at maxWindows entries.
 */
export class TelemetryThresholdTracker {
  private readonly windows = new Map<number, WindowThresholdState>();

  clear(): void {
    this.windows.clear();
  }

  evaluateAndClaim(params: {
    readonly activity: ProposalActivityResponse;
    readonly thresholds: TelemetryThresholdConfig;
    readonly nowMs: number;
    readonly maxWindows: number;
  }): TelemetryThresholdTrigger | null {
    const { activity, thresholds, nowMs, maxWindows } = params;
    const maxPerWindow = Math.max(
      1,
      Math.trunc(thresholds.maxNotificationsPerWindow ?? 1),
    );
    const cooldownMs =
      thresholds.cooldownMs !== undefined &&
      Number.isFinite(thresholds.cooldownMs) &&
      thresholds.cooldownMs > 0
        ? Math.trunc(thresholds.cooldownMs)
        : undefined;

    let state = this.windows.get(activity.windowStartMs);
    if (state !== undefined) {
      if (state.count >= maxPerWindow) {
        return null;
      }
      if (cooldownMs !== undefined && nowMs - state.lastNotifiedAt < cooldownMs) {
        return null;
      }
    }

    const candidates: TelemetryThresholdTrigger[] = [];
    if (
      thresholds.minVerifiedSubmissions !== undefined &&
      activity.verifiedSubmissions >= thresholds.minVerifiedSubmissions
    ) {
      candidates.push("verified_submissions");
    }
    if (
      thresholds.minDistinctSigners !== undefined &&
      activity.distinctSigners >= thresholds.minDistinctSigners
    ) {
      candidates.push("distinct_signers");
    }
    if (
      thresholds.minAdmittedStages !== undefined &&
      activity.admittedStages >= thresholds.minAdmittedStages
    ) {
      candidates.push("admitted_stages");
    }
    if (thresholds.minProposalGroupStages !== undefined) {
      const topGroupStages = activity.proposalGroups[0]?.admittedStages ?? 0;
      if (topGroupStages >= thresholds.minProposalGroupStages) {
        candidates.push("proposal_group_stages");
      }
    }
    if (
      thresholds.minRateLimited !== undefined &&
      activity.rateLimited >= thresholds.minRateLimited
    ) {
      candidates.push("rate_limited");
    }
    if (
      thresholds.minPreAuthRefusals !== undefined &&
      activity.preAuthRefusals >= thresholds.minPreAuthRefusals
    ) {
      candidates.push("pre_auth_refusals");
    }

    for (const trigger of candidates) {
      if (cooldownMs === undefined && state?.firedTriggers.has(trigger)) {
        continue;
      }
      if (state === undefined) {
        state = {
          count: 0,
          lastNotifiedAt: 0,
          firedTriggers: new Set<TelemetryThresholdTrigger>(),
        };
        this.windows.set(activity.windowStartMs, state);
      }
      state.count += 1;
      state.lastNotifiedAt = nowMs;
      state.firedTriggers.add(trigger);
      this.evictOldest(Math.max(1, maxWindows));
      return trigger;
    }

    return null;
  }

  private evictOldest(maxWindows: number): void {
    if (this.windows.size <= maxWindows) return;
    const keys = Array.from(this.windows.keys()).sort((a, b) => a - b);
    const excess = keys.length - maxWindows;
    for (let i = 0; i < excess; i++) {
      this.windows.delete(keys[i]!);
    }
  }
}
