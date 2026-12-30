import type { ArtifactKind, SignedArtifact } from "@bedstone/core";
import type {
  BedstoneOutboxEmitter,
  BedstoneQueueBinding,
  ClaimCheckEvent,
} from "./types.js";

export function buildArtifactSummary(artifact: SignedArtifact): string {
  switch (artifact.kind) {
    case "inception":
      return `inception rp=${artifact.rp_id}`;
    case "policy":
      return artifact.reason ? `policy: ${artifact.reason}` : `policy on ${artifact.ref}`;
    case "commit":
      return artifact.message;
    case "stage":
      return `stage ${artifact.stage_id}: ${artifact.summary}`;
    case "promote":
      return artifact.message
        ? `promote ${artifact.stage_digest.slice(0, 12)}: ${artifact.message}`
        : `promote ${artifact.stage_digest.slice(0, 12)} onto ${artifact.ref}`;
    case "ticket_delta":
      return `ticket ${artifact.ticket_id}${artifact.status ? ` [${artifact.status}]` : ""}${artifact.title ? `: ${artifact.title}` : ""}`;
    case "note":
      return artifact.title ? `note: ${artifact.title}` : artifact.body.slice(0, 120);
    case "alert":
      return `alert [${artifact.severity}] ${artifact.code}: ${artifact.message}`;
    case "approval":
      return `approval [${artifact.decision}] ${artifact.target_digest.slice(0, 12)}`;
  }
}

export function extractArtifactRef(artifact: SignedArtifact): string | undefined {
  if ("ref" in artifact) {
    return artifact.ref;
  }
  if (artifact.kind === "stage" && artifact.target_ref !== undefined) {
    return artifact.target_ref;
  }
  return undefined;
}

export function buildClaimCheckEvent(params: {
  readonly bedstoneId: string;
  readonly seq: number;
  readonly digest: string;
  readonly artifact: SignedArtifact;
  readonly actorKeyId: string;
  readonly delegation?: {
    readonly issuerId: string;
    readonly delegateId: string;
    readonly certDigest: string;
  };
}): ClaimCheckEvent {
  const ref = extractArtifactRef(params.artifact);
  return {
    bedstoneId: params.bedstoneId,
    seq: params.seq,
    digest: params.digest,
    kind: params.artifact.kind,
    ...(ref !== undefined ? { ref } : {}),
    actorKeyId: params.actorKeyId,
    ...(params.delegation !== undefined ? { delegation: params.delegation } : {}),
    summary: buildArtifactSummary(params.artifact),
    occurredAt: params.artifact.signed_at,
  };
}

export function createQueueOutboxEmitter(
  queue: BedstoneQueueBinding,
): BedstoneOutboxEmitter {
  return {
    async emit(event: ClaimCheckEvent): Promise<void> {
      await queue.send(event);
    },
  };
}

export function createCallbackOutboxEmitter(
  callback: (event: ClaimCheckEvent) => Promise<void> | void,
): BedstoneOutboxEmitter {
  return {
    async emit(event: ClaimCheckEvent): Promise<void> {
      await callback(event);
    },
  };
}

export type OutboxRow = {
  readonly id: number;
  readonly bedstone_id: string;
  readonly seq: number;
  readonly digest: string;
  readonly kind: string;
  readonly ref: string | null;
  readonly actor_key_id: string;
  readonly delegation_json?: string | null;
  readonly summary: string;
  readonly occurred_at: number;
  readonly delivered_at: number | null;
  readonly attempts?: number;
  readonly last_error?: string | null;
  readonly dead_lettered_at?: number | null;
};

export function outboxRowToClaimCheck(row: OutboxRow): ClaimCheckEvent {
  let delegation:
    | {
        readonly issuerId: string;
        readonly delegateId: string;
        readonly certDigest: string;
      }
    | undefined;
  if (typeof row.delegation_json === "string" && row.delegation_json.length > 0) {
    try {
      const parsed = JSON.parse(row.delegation_json) as {
        issuerId?: unknown;
        delegateId?: unknown;
        certDigest?: unknown;
      };
      if (
        typeof parsed.issuerId === "string" &&
        typeof parsed.delegateId === "string" &&
        typeof parsed.certDigest === "string"
      ) {
        delegation = {
          issuerId: parsed.issuerId,
          delegateId: parsed.delegateId,
          certDigest: parsed.certDigest,
        };
      }
    } catch {
      // Ignore malformed legacy delegation_json
    }
  }
  return {
    bedstoneId: row.bedstone_id,
    seq: row.seq,
    digest: row.digest,
    kind: row.kind as ArtifactKind,
    ...(row.ref !== null ? { ref: row.ref } : {}),
    actorKeyId: row.actor_key_id,
    ...(delegation !== undefined ? { delegation } : {}),
    summary: row.summary,
    occurredAt: row.occurred_at,
  };
}
