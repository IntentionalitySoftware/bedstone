import { actor, event, UserError } from "rivetkit";
import { db } from "rivetkit/db";
import { ok, type Result } from "@bedstone/core";
import { BedstoneHost, type BedstoneHostOptions } from "./host.js";
import { serve } from "./http.js";
import { resolveLimits } from "./limits.js";
import type { OperationName, Operations } from "./operations.js";
import type { BedstoneEvent } from "./outbox.js";
import { initializeSchema } from "./schema.js";
import { BedstoneDatabase } from "./sql.js";
import { TokenVerifier } from "./tokens.js";

/** The event that `broadcastEvents` sends to connected clients. */
export const BEDSTONE_EVENT = "bedstone:event" as const;

/** The events a client can subscribe to. Spelled out because RivetKit does not export the type `event()` returns. */
export type BedstoneActorEvents = {
  readonly "bedstone:event": { readonly _eventType?: BedstoneEvent };
};

const MAINTENANCE_ACTION = "bedstoneMaintenance" as const;

export interface BedstoneActorOptions extends BedstoneHostOptions {
  /**
   * Broadcast `bedstone:event` to connected clients for every accepted artifact. A client connects with
   * `params: { token }`, where the token has the `read` scope and no `refs` or `pathPrefixes`.
   */
  readonly broadcastEvents?: boolean;
}

/** Every action reads its access token from here. HTTP requests send `Authorization: Bearer <token>` instead. */
export interface BedstoneConnectionParams {
  readonly token?: string;
}

/** What the actor keeps in `c.vars`. Exported so that a registry using this actor can emit declarations. */
export interface BedstoneActorVars {
  readonly host: BedstoneHost;
  readonly repoKey: string;
}

/**
 * The `repoKey` of an actor key: the key itself when it has a single part, otherwise its parts as a JSON array, so that
 * `["a", "b"]` and `["a/b"]` can never be mistaken for each other.
 */
export function repoKeyForActor(key: string | readonly string[]): string {
  const parts = typeof key === "string" ? [key] : key;
  return parts.length === 1 && !parts[0]!.startsWith("[") ? parts[0]! : JSON.stringify(parts);
}

interface Connection {
  readonly params: unknown;
  disconnect(reason?: string): Promise<void>;
}

function tokenOf(params: unknown): string | undefined {
  const token = (params as BedstoneConnectionParams | null | undefined)?.token;
  return typeof token === "string" ? token : undefined;
}

/** Drops connections whose token has expired, so that a subscription ends with its token instead of outliving it. */
async function dropExpired(host: BedstoneHost, connections: Iterable<Connection>): Promise<void> {
  for (const connection of connections) {
    if (!(await host.canConnect(tokenOf(connection.params)))) await connection.disconnect("The access token is no longer valid");
  }
}

interface Schedule {
  at(timestamp: number, action: string): Promise<string>;
  cancel(id: string): Promise<boolean>;
  list(): Promise<readonly { readonly id: string; readonly action: string }[]>;
}

/** Keeps a single entry for maintenance. The new one is written before the old one is cancelled. */
async function scheduleMaintenance(schedule: Schedule, delayMs: number): Promise<void> {
  const previous = (await schedule.list()).filter(({ action }) => action === MAINTENANCE_ACTION);
  await schedule.at(Date.now() + delayMs, MAINTENANCE_ACTION);
  for (const { id } of previous) await schedule.cancel(id);
}

interface ActionContext {
  readonly vars: BedstoneActorVars;
  readonly conn?: { readonly params?: unknown };
}

type Output<K extends OperationName> = Result<Operations[K]["output"]>;

/** An action is the operation of the same name, for the token of the connection. */
function act<K extends OperationName>(name: K, c: ActionContext, input: unknown = {}): Promise<Output<K>> {
  return c.vars.host.call(name, tokenOf(c.conn?.params), () => ok(input));
}

async function exportBundle(c: ActionContext, input?: Operations["exportBundle"]["input"]): Promise<Result<string>> {
  const opened = await act("exportBundle", c, input);
  if (!opened.ok) return opened;
  const lines: string[] = [];
  for await (const line of opened.value) {
    if (!line.ok) return line;
    lines.push(line.value);
  }
  return ok(lines.join(""));
}

type Input<K extends OperationName> = Operations[K]["input"];

/**
 * Creates a Rivet Actor that hosts one Bedstone repository per actor key.
 *
 * @example
 * export const registry = setup({ use: { bedstone: createBedstoneActor({ tokens: { hmacSecret } }) } });
 */
export function createBedstoneActor(options: BedstoneActorOptions) {
  // These throw here, when the module loads, instead of on the first request.
  resolveLimits(options.resourceLimits);
  new TokenVerifier(options.tokens);

  const events: BedstoneActorEvents = {
    [BEDSTONE_EVENT]: event<BedstoneEvent, ActionContext>({
      canSubscribe: (c) => c.vars.host.canConnect(tokenOf(c.conn?.params)),
    }),
  };

  return actor({
    options: { actionTimeout: 300_000 },
    db: db({ onMigrate: initializeSchema }),
    events,
    createVars: async (c): Promise<BedstoneActorVars> => {
      const repoKey = repoKeyForActor(c.key);
      const host: BedstoneHost = await BedstoneHost.open(options, {
        database: new BedstoneDatabase(c.db),
        blobNamespace: c.actorId,
        repoKey,
        scheduleMaintenance: (delayMs) => scheduleMaintenance(c.schedule, delayMs),
        inBackground: (work) => c.waitUntil(work),
        ...(options.broadcastEvents === true
          ? {
              broadcast: async (sent: BedstoneEvent) => {
                await dropExpired(host, c.conns.values());
                c.broadcast(BEDSTONE_EVENT, sent);
              },
            }
          : {}),
      });
      return { host, repoKey };
    },
    // Work that a crash or a restart interrupted is picked up again.
    onWake: (c) => c.waitUntil(c.vars.host.maintain().catch((error) => console.error("Bedstone maintenance failed", error))),
    onSleep: (c) => c.vars.host.flush().catch(() => {}),
    // RivetKit also runs this for every action and HTTP request. Those carry their own token and hold nothing open.
    onBeforeConnect: async (c, params) => {
      if (c.request?.headers.get("upgrade")?.toLowerCase() !== "websocket") return;
      if (!(await c.vars.host.canConnect(tokenOf(params)))) {
        throw new UserError("Connecting needs an access token with the read scope in the connection params", { code: "unauthorized" });
      }
    },
    onRequest: (c, request) => serve(c.vars.host, request, c.vars.repoKey),
    actions: {
      submitArtifact: (c, artifact: Input<"submitArtifact">) => act("submitArtifact", c, artifact),
      putBlob: (c, bytes: Input<"putBlob">) => act("putBlob", c, bytes),
      getBlob: (c, input: Input<"getBlob">) => act("getBlob", c, input),
      getArtifact: (c, input: Input<"getArtifact">) => act("getArtifact", c, input),
      listFiles: (c, input: Input<"listFiles">) => act("listFiles", c, input),
      getFile: (c, input: Input<"getFile">) => act("getFile", c, input),
      getState: (c) => act("getState", c),
      getFingerprint: (c, input?: Input<"getFingerprint">) => act("getFingerprint", c, input),
      getRefs: (c) => act("getRefs", c),
      getStages: (c, input?: Input<"getStages">) => act("getStages", c, input),
      getStageGates: (c, input: Input<"getStageGates">) => act("getStageGates", c, input),
      getLogEntries: (c, input: Input<"getLogEntries">) => act("getLogEntries", c, input),
      getTimeline: (c, filter?: Input<"getTimeline">) => act("getTimeline", c, filter),
      diff: (c, input: Input<"diff">) => act("diff", c, input),
      changes: (c, input: Input<"changes">) => act("changes", c, input),
      blame: (c, input: Input<"blame">) => act("blame", c, input),
      explainArtifact: (c, input: Input<"explainArtifact">) => act("explainArtifact", c, input),
      search: (c, input: Input<"search">) => act("search", c, input),
      exportBundle: (c, input?: Input<"exportBundle">) => exportBundle(c, input),
      getCheckpoint: (c) => act("getCheckpoint", c),
      getCheckpoints: (c, input: Input<"getCheckpoints">) => act("getCheckpoints", c, input),
      getHealth: (c) => act("getHealth", c),
      getResources: (c) => act("getResources", c),
      getTelemetry: (c) => act("getTelemetry", c),
      gcStages: (c) => act("gcStages", c),
      verifyAndRebuild: (c) => act("verifyAndRebuild", c),
      createToken: (c, request: Input<"createToken">) => act("createToken", c, request),
      erase: (c, input: Input<"erase">) => act("erase", c, input),
      /** Runs from `c.schedule` only. Clients can reach every action, and this one has no token to check. */
      [MAINTENANCE_ACTION]: async (c) => {
        if (c.scheduledFire !== undefined) await c.vars.host.maintain();
      },
    },
  });
}
