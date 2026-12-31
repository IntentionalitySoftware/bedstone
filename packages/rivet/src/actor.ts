import { actor, event, UserError } from "rivetkit";
import { db } from "rivetkit/db";
import { err, ok, type BedstoneError, type Result } from "@bedstone/core";
import type { BedstoneRealtimeEvent } from "./events.js";
import {
  BedstoneRepositoryHost,
  type AlarmPort,
  type BedstoneHostOptions,
} from "./host.js";
import { resolveResourceLimits } from "./resources.js";
import { initializeSchema } from "./schema.js";
import { BedstoneDatabase } from "./sql.js";
import type { GetProposalActivityRequest } from "./telemetry.js";
import type {
  AdminRequest,
  ExplainArtifactRequest,
  GcStagesRequest,
  GetBlobRequest,
  GetFileRequest,
  GetHistoryRequest,
  GetStageGatesRequest,
  GetStagesRequest,
  GetStateRequest,
  ListFilesRequest,
  PutBlobRequest,
  ReadRequest,
  SearchRequest,
  SubmitArtifactRequest,
} from "./types.js";

/** The event name that `broadcastEvents` uses. */
export const BEDSTONE_EVENT = "bedstone:event" as const;

/** The events a client can subscribe to. Spelled out because RivetKit does not export the type `event()` returns. */
export type BedstoneActorEvents = {
  readonly "bedstone:event": { readonly _eventType?: BedstoneRealtimeEvent };
};

const CLEANUP_ACTION = "bedstoneCleanup" as const;

export interface BedstoneActorOptions extends BedstoneHostOptions {
  /**
   * Broadcast `bedstone:event` to connected clients after every committed artifact. When tokens are required, a client
   * must connect with `params: { token }` holding a `read` token to subscribe.
   */
  readonly broadcastEvents?: boolean;
}

export interface BedstoneConnectionParams {
  readonly token?: string;
}

/** What the actor keeps in `c.vars`. Exported so that a registry using this actor can emit declarations. */
export interface BedstoneActorVars {
  readonly host: BedstoneRepositoryHost;
}

interface SubscribeContext {
  readonly conn?: { readonly params?: unknown };
  readonly vars: BedstoneActorVars;
}

type FieldType = "string" | "number" | "boolean" | "bytes" | "blobs" | "kinds" | "any";

const FIELD_CHECKS: Readonly<Record<FieldType, (value: unknown) => boolean>> = {
  string: (value) => typeof value === "string",
  number: (value) => typeof value === "number" && Number.isFinite(value),
  boolean: (value) => typeof value === "boolean",
  bytes: (value) => value instanceof Uint8Array,
  blobs: (value) =>
    typeof value === "object" &&
    value !== null &&
    Object.values(value).every((bytes) => bytes instanceof Uint8Array),
  kinds: (value) =>
    typeof value === "string" ||
    (Array.isArray(value) && value.every((kind) => typeof kind === "string")),
  any: () => true,
};

/**
 * Checks an action argument. Any client can call an action with any value, so TypeScript's types prove nothing here,
 * and an unknown field is refused rather than ignored.
 */
function parseRequest<T>(
  input: unknown,
  required: Readonly<Record<string, FieldType>>,
  optional: Readonly<Record<string, FieldType>>,
): Result<T, BedstoneError> {
  const invalid = (message: string, path?: string) =>
    err({ code: "InvalidManifest", message, ...(path !== undefined ? { path } : {}) } as const);
  const value = input ?? {};
  if (typeof value !== "object" || Array.isArray(value)) {
    return invalid("Action argument must be an object");
  }
  const fields: Record<string, FieldType> = { token: "string", ...optional, ...required };
  const request: Record<string, unknown> = {};
  for (const [name, entry] of Object.entries(value)) {
    if (!Object.hasOwn(fields, name)) return invalid(`Unknown field "${name}"`, name);
    if (entry === undefined || entry === null) continue;
    if (!FIELD_CHECKS[fields[name]!](entry)) {
      return invalid(`Field "${name}" has the wrong type`, name);
    }
    request[name] = entry;
  }
  for (const name of Object.keys(required)) {
    if (request[name] === undefined) return invalid(`Field "${name}" is required`, name);
  }
  return ok(request as T);
}

interface ActorSchedule {
  at(timestamp: number, action: string): Promise<string>;
  cancel(id: string): Promise<boolean>;
  list(): Promise<ReadonlyArray<{ readonly id: string; readonly action: string; readonly runAt: number }>>;
}

/**
 * The `repoKey` that binds a capability token to one actor key: the key itself when it has a single part, otherwise its
 * parts as a JSON array, so that `["a", "b"]` and `["a/b"]` can never be mistaken for each other.
 */
export function repoKeyForActor(key: string | readonly string[]): string {
  const parts = typeof key === "string" ? [key] : key;
  return parts.length === 1 && !parts[0]!.startsWith("[") ? parts[0]! : JSON.stringify(parts);
}

interface LiveConnection {
  readonly params: unknown;
  disconnect(reason?: string): Promise<void>;
}

function tokenOf(params: unknown): string | undefined {
  const token = (params as BedstoneConnectionParams | null | undefined)?.token;
  return typeof token === "string" ? token : undefined;
}

/**
 * Sends events one after another. Before each one it drops connections whose token has expired or lost its key, so
 * a subscription ends with its token instead of outliving it.
 */
function createBroadcaster(
  host: () => BedstoneRepositoryHost,
  connections: () => Iterable<LiveConnection>,
  send: (event: BedstoneRealtimeEvent) => void,
): (event: BedstoneRealtimeEvent) => Promise<void> {
  let sending: Promise<void> = Promise.resolve();
  const dropExpired = async () => {
    const valid = new Map<string | undefined, boolean>();
    for (const connection of connections()) {
      const token = tokenOf(connection.params);
      let isValid = valid.get(token);
      if (isValid === undefined) {
        isValid = await host().canConnect(token, { recordRefusal: false });
        valid.set(token, isValid);
      }
      if (!isValid) await connection.disconnect("The capability token is no longer valid");
    }
  };
  return (event) => {
    sending = sending.then(async () => {
      try {
        await dropExpired();
        send(event);
      } catch (error) {
        // Clients that miss an event catch up from the history.
        console.error("Bedstone event was not broadcast", error);
      }
    });
    return sending;
  };
}

/** Keeps a single `c.schedule` entry for cleanup. The new entry is written before the old one is cancelled. */
function createAlarmPort(schedule: ActorSchedule): AlarmPort {
  const pending = async () =>
    (await schedule.list()).filter((entry) => entry.action === CLEANUP_ACTION);
  return {
    async get() {
      const times = (await pending()).map((entry) => entry.runAt);
      return times.length > 0 ? Math.min(...times) : null;
    },
    async set(atMs) {
      const previous = await pending();
      await schedule.at(atMs, CLEANUP_ACTION);
      for (const entry of previous) await schedule.cancel(entry.id);
    },
    async clear() {
      for (const entry of await pending()) await schedule.cancel(entry.id);
    },
  };
}

/**
 * Creates a Rivet Actor definition that hosts one Bedstone repository per actor key.
 *
 * @example
 * export const registry = setup({ use: { bedstone: createBedstoneActor({ tokenVerifier: { hmacSecret } }) } });
 */
export function createBedstoneActor(options: BedstoneActorOptions = {}) {
  // Throws here, when the module loads, instead of on the first request.
  resolveResourceLimits(options.resourceLimits);

  const events: BedstoneActorEvents = {
    [BEDSTONE_EVENT]: event<BedstoneRealtimeEvent, SubscribeContext>({
      canSubscribe: (c) => c.vars.host.canConnect(tokenOf(c.conn?.params)),
    }),
  };

  return actor({
    options: { actionTimeout: 300_000 },
    db: db({ onMigrate: initializeSchema }),
    events,
    createVars: async (c): Promise<BedstoneActorVars> => {
      const broadcast = createBroadcaster(
        () => host,
        () => c.conns.values(),
        (committed) => c.broadcast(BEDSTONE_EVENT, committed),
      );
      const host = await BedstoneRepositoryHost.open(options, {
        database: new BedstoneDatabase(c.db),
        alarm: createAlarmPort(c.schedule),
        blobNamespace: c.actorId,
        repoKey: repoKeyForActor(c.key),
        runInBackground: (work) => c.waitUntil(work),
        ...(options.broadcastEvents === true
          ? { onCommitted: (committed) => c.waitUntil(broadcast(committed)) }
          : {}),
      });
      return { host };
    },
    onWake: (c) => c.vars.host.resumeAlarm(),
    onSleep: (c) => c.vars.host.flushTelemetry(),
    // RivetKit also runs this for every action and HTTP request. Those carry their own token and hold nothing open.
    onBeforeConnect: async (c, params) => {
      if (c.request?.headers.get("upgrade")?.toLowerCase() !== "websocket") return;
      if (!(await c.vars.host.canConnect(tokenOf(params)))) {
        throw new UserError("Connecting requires a valid capability token with read scope in the connection params", {
          code: "invalid_capability_token",
        });
      }
    },
    onRequest: (c, request) => c.vars.host.fetch(request),
    actions: {
      submitArtifact: async (c, input: SubmitArtifactRequest) => {
        const req = parseRequest<SubmitArtifactRequest>(
          input,
          {},
          { artifact: "any", rawJson: "string", blobs: "blobs" },
        );
        return req.ok ? c.vars.host.submitArtifact(req.value) : req;
      },
      putBlob: async (c, input: PutBlobRequest) => {
        const req = parseRequest<PutBlobRequest>(
          input,
          { bytes: "bytes" },
          { expectedSha256: "string" },
        );
        return req.ok ? c.vars.host.putBlob(req.value) : req;
      },
      getBlob: async (c, input: GetBlobRequest) => {
        const req = parseRequest<GetBlobRequest>(input, { sha256: "string" }, {});
        return req.ok ? c.vars.host.getBlob(req.value) : req;
      },
      getFile: async (c, input: GetFileRequest) => {
        const req = parseRequest<GetFileRequest>(
          input,
          { path: "string" },
          { ref: "string", includeContent: "boolean" },
        );
        return req.ok ? c.vars.host.getFile(req.value) : req;
      },
      listFiles: async (c, input?: ListFilesRequest) => {
        const req = parseRequest<ListFilesRequest>(
          input,
          {},
          { ref: "string", prefix: "string", inline: "boolean", limit: "number", cursor: "string" },
        );
        return req.ok ? c.vars.host.listFiles(req.value) : req;
      },
      getState: async (c, input?: GetStateRequest) => {
        const req = parseRequest<GetStateRequest>(input, {}, { includeTrees: "boolean" });
        return req.ok ? c.vars.host.getState(req.value) : req;
      },
      getHistory: async (c, input?: GetHistoryRequest) => {
        const req = parseRequest<GetHistoryRequest>(
          input,
          {},
          { ref: "string", kind: "kinds", limit: "number", cursor: "number", reverse: "boolean" },
        );
        return req.ok ? c.vars.host.getHistory(req.value) : req;
      },
      getStages: async (c, input?: GetStagesRequest) => {
        const req = parseRequest<GetStagesRequest>(
          input,
          {},
          { status: "string", ref: "string", limit: "number", cursor: "number" },
        );
        return req.ok ? c.vars.host.getStages(req.value) : req;
      },
      getStageGates: async (c, input: GetStageGatesRequest) => {
        const req = parseRequest<GetStageGatesRequest>(
          input,
          { stageDigest: "string" },
          { ref: "string" },
        );
        return req.ok ? c.vars.host.getStageGates(req.value) : req;
      },
      getCheckpoint: async (c, input?: ReadRequest) => {
        const req = parseRequest<ReadRequest>(input, {}, {});
        return req.ok ? c.vars.host.getCheckpoint(req.value) : req;
      },
      search: async (c, input: SearchRequest) => {
        const req = parseRequest<SearchRequest>(
          input,
          { query: "string" },
          { kind: "string", ref: "string", limit: "number" },
        );
        return req.ok ? c.vars.host.search(req.value) : req;
      },
      explainArtifact: async (c, input: ExplainArtifactRequest) => {
        const req = parseRequest<ExplainArtifactRequest>(
          input,
          { subject: "string" },
          { asOfMs: "number", metadataOnly: "boolean" },
        );
        return req.ok ? c.vars.host.explainArtifact(req.value) : req;
      },
      exportBundle: async (c, input?: ReadRequest) => {
        const req = parseRequest<ReadRequest>(input, {}, {});
        return req.ok ? c.vars.host.exportBundle(req.value) : req;
      },
      gcStages: async (c, input?: GcStagesRequest) => {
        const req = parseRequest<GcStagesRequest>(input, {}, { maxStages: "number" });
        return req.ok ? c.vars.host.gcStages(req.value) : req;
      },
      verifyAndRebuild: async (c, input?: AdminRequest) => {
        const req = parseRequest<AdminRequest>(input, {}, {});
        return req.ok ? c.vars.host.verifyAndRebuild(req.value) : req;
      },
      getResources: async (c, input?: ReadRequest) => {
        const req = parseRequest<ReadRequest>(input, {}, {});
        return req.ok ? c.vars.host.getResourceStatus(req.value) : req;
      },
      getProposalActivity: async (c, input?: GetProposalActivityRequest) => {
        const req = parseRequest<GetProposalActivityRequest>(
          input,
          {},
          { windowSeconds: "number", sinceMs: "number", limit: "number" },
        );
        return req.ok ? c.vars.host.getProposalActivity(req.value) : req;
      },
      purgeTelemetry: async (c, input?: AdminRequest) => {
        const req = parseRequest<AdminRequest>(input, {}, {});
        return req.ok ? c.vars.host.purgeTelemetry(req.value) : req;
      },
      /** Runs from `c.schedule` only; clients can reach every action, and this one has no token to check. */
      [CLEANUP_ACTION]: async (c) => {
        if (c.scheduledFire !== undefined) await c.vars.host.onAlarm();
      },
    },
  });
}
