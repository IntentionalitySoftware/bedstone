import { stat } from "node:fs/promises";
import { resolve } from "node:path";
import {
  applyDelta,
  computeStateFingerprint,
  decodeBundle,
  digestSigned,
  encodeBundle,
  ok,
  stateFingerprintAt,
  utf8Decode,
  utf8Encode,
  type BundleCheckpointResult,
  type Checkpoint,
  type CheckpointPin,
  type DecodedBundle,
  type PlacedCheckpoint,
  type StateFingerprint,
} from "@bedstone/core";
import { command } from "../args.js";
import type { Context } from "../context.js";
import { readInput, readRegularFile, writeFileAtomic } from "../files.js";
import { answer, openHost, openReader, openRepo, readPin, renderValue, verifyFullBundle, writePin, type Repo } from "../repo.js";
import { fail, type CliResult, type Output } from "../result.js";
import { LOCK_LOST, currentStore, ensureStoreDirectories, inspectStore, saveBlobs, storePaths, withStoreLock, writeStore, type OpenStore } from "../store.js";

/** The checkpoints with a version after `after`, in order. */
function checkpointsAfter(checkpoints: readonly PlacedCheckpoint[], after: number): readonly PlacedCheckpoint[] {
  return checkpoints.filter(({ checkpoint }) => checkpoint.checkpointVersion > after);
}

/**
 * The checkpoints that go into a bundle: the latest, and with a version the ones after it (§16.6). A delta takes none
 * when the latest describes a position before its cursor, because a bundle may not end with such a checkpoint (§16.3).
 */
function selectCheckpoints(checkpoints: readonly PlacedCheckpoint[], after: number | undefined, sinceSeq = 0): readonly PlacedCheckpoint[] {
  const chain = after === undefined ? checkpoints.slice(-1) : checkpointsAfter(checkpoints, after);
  return (chain.at(-1)?.atSeq ?? 0) >= sinceSeq ? chain : [];
}

interface ExportOptions {
  readonly sinceSeq?: number;
  readonly checkpointsAfter?: number;
  readonly withBlobs: boolean;
}

async function encodeRepo(repo: Repo, { sinceSeq, checkpointsAfter: after, withBlobs }: ExportOptions): Promise<CliResult<Uint8Array>> {
  const { state, logId, lastSeq, blobs, checkpoints } = repo;
  const base = sinceSeq ? stateFingerprintAt(state, sinceSeq) : undefined;
  if (base && !base.ok) return base;
  const encoded = await encodeBundle(state, {
    logId,
    toSeq: lastSeq,
    ...(base ? { sinceSeq, baseStateFingerprint: base.value.stateFingerprint } : {}),
    blobs: withBlobs ? blobs : "none",
    checkpoints: selectCheckpoints(checkpoints, after, base ? sinceSeq : 0),
  });
  return encoded.ok ? ok(utf8Encode(encoded.value)) : encoded;
}

/** Downloads a bundle as the host wrote it. A full one is verified before anyone gets to rely on it. */
async function downloadBundle(context: Context, { sinceSeq, checkpointsAfter: after, withBlobs }: ExportOptions): Promise<CliResult<Uint8Array>> {
  const host = openHost(context);
  if (!host.ok) return host;
  let cursor = {};
  if (sinceSeq) {
    const at = await host.value.get("/fingerprint", { atSeq: sinceSeq });
    if (!at.ok) return at;
    const { fingerprint, logId } = at.value as unknown as { fingerprint: StateFingerprint; logId: string };
    cursor = { sinceSeq, logId, baseStateFingerprint: fingerprint.stateFingerprint };
  }
  const bytes = await host.value.getBytes("/bundle", { ...cursor, checkpointsAfter: after, ...(withBlobs ? {} : { blobs: "none" }) });
  if (!bytes.ok) return bytes;
  const { expectedId } = context.globals;
  if (!sinceSeq) {
    const verified = await verifyFullBundle(bytes.value, { expectedId });
    return verified.ok ? bytes : verified;
  }
  const decoded = await decodeBundle(bytes.value);
  if (!decoded.ok) return decoded;
  const { repoId } = decoded.value.header;
  return expectedId === undefined || repoId === expectedId
    ? bytes
    : { ok: false, error: { code: "DigestMismatch", message: "This is not the expected repository", expected: expectedId, actual: repoId } };
}

export const exportBundle = command({
  summary: "Write a full or delta bundle",
  usage: "export [--out <file>] [--since-seq <n>] [--checkpoints-after <version>] [--blobs all|none]",
  options: { out: "text", "since-seq": "integer", "checkpoints-after": "integer", blobs: "text" },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("export takes no arguments, only options");
    if (values.blobs !== undefined && values.blobs !== "all" && values.blobs !== "none") return fail("--blobs takes all or none");
    const options: ExportOptions = {
      sinceSeq: values["since-seq"],
      checkpointsAfter: values["checkpoints-after"],
      withBlobs: values.blobs !== "none",
    };
    let bytes: CliResult<Uint8Array>;
    if (context.globals.remote) {
      bytes = await downloadBundle(context, options);
    } else {
      const repo = await openRepo(context);
      bytes = repo.ok ? await encodeRepo(repo.value, options) : repo;
    }
    if (!bytes.ok) return bytes;
    const text = utf8Decode(bytes.value);
    if (!text.ok) return text;
    const header = JSON.parse(text.value.slice(0, text.value.indexOf("\n"))) as DecodedBundle["header"];
    const { type: _, ...value } = { ...header, bytes: bytes.value.length };
    if (values.out === undefined || values.out === "-") {
      if (context.globals.json) return fail("--json describes the bundle, so the bundle itself needs --out <file>");
      return ok({ value, lines: [], raw: text.value });
    }
    const written = await writeFileAtomic(resolve(context.io.cwd, values.out), bytes.value, { label: "bundle" });
    if (!written.ok) return written;
    return ok({ value: { ...value, out: written.value }, lines: [`Wrote ${written.value}`, ...renderValue(value, "  ")] });
  },
});

async function isDirectory(path: string): Promise<boolean> {
  return stat(path).then((info) => info.isDirectory(), () => false);
}

/** Reads what `verify` is pointed at. A store is verified as the bundle that it exports. */
async function readVerifiable(context: Context, target: string | undefined): Promise<CliResult<Uint8Array>> {
  const { io, globals } = context;
  const named = target ?? globals.bundle;
  if (named !== undefined && !(named !== "-" && (await isDirectory(resolve(io.cwd, named))))) return readInput(io, named, "bundle");
  const dir = named !== undefined ? resolve(io.cwd, named) : globals.dir;
  const repo = await openRepo({ ...context, globals: { json: globals.json, verifyRemote: false, dir } });
  return repo.ok ? encodeRepo(repo.value, { withBlobs: true }) : repo;
}

export const verify = command({
  summary: "Verify a bundle or a store, without any network access",
  usage: `verify [<bundle> | - | <dir>] [--pin-file <file>] [--require-checkpoint | --allow-missing-checkpoint]
       [--expect-fingerprint <fingerprint>]`,
  options: {
    "pin-file": "text",
    "require-checkpoint": "flag",
    "allow-missing-checkpoint": "flag",
    "expect-fingerprint": "text",
  },
  async run(context, values, [target, ...rest]) {
    const { io, globals } = context;
    if (rest.length > 0) return fail("verify takes one bundle");
    if (globals.remote) return fail("verify is strictly offline: export or sync first, then verify the result");
    if (values["require-checkpoint"] && values["allow-missing-checkpoint"]) {
      return fail("--require-checkpoint and --allow-missing-checkpoint exclude each other");
    }
    const pinPath = values["pin-file"] !== undefined ? resolve(io.cwd, values["pin-file"]) : undefined;
    const pin = pinPath !== undefined ? await readPin(pinPath) : ok(undefined);
    if (!pin.ok) return pin;
    const bytes = await readVerifiable(context, target);
    if (!bytes.ok) return bytes;
    const expectedHeadFingerprint = values["expect-fingerprint"];
    const verified = await verifyFullBundle(bytes.value, {
      requireCheckpoint: values["require-checkpoint"] || pinPath !== undefined,
      ...(globals.expectedId !== undefined ? { expectedId: globals.expectedId } : {}),
      ...(expectedHeadFingerprint !== undefined ? { expectedHeadFingerprint } : {}),
      ...(pin.value ? { pinnedCheckpoint: pin.value } : {}),
    });
    if (!verified.ok) return verified;
    const { result, state } = verified.value;
    const { checkpoint } = result;
    // Where the policy promises checkpoints, a bundle without one can hide that artifacts are missing (§16.7).
    if (!checkpoint && state.activePolicy.checkpointPolicy && expectedHeadFingerprint === undefined && !values["allow-missing-checkpoint"]) {
      return {
        ok: false,
        error: {
          code: "CheckpointRequired",
          message: "The policy defines checkpoints and the bundle has none, so nothing shows that it is complete (pass --allow-missing-checkpoint to accept that)",
        },
      };
    }
    if (pinPath !== undefined && checkpoint) {
      const written = await writePin(pinPath, checkpoint.nextPin);
      if (!written.ok) return written;
    }
    const { refs, fingerprint, ...summary } = result;
    return ok({
      value: result,
      lines: [
        `VERIFIED ${result.repoId}`,
        ...renderValue({ ...summary, stateFingerprint: fingerprint.stateFingerprint, refs }, "  "),
        result.attestedThroughSeq === 0
          ? "  Every artifact is valid. Nothing here shows that the log is complete."
          : `  Complete through seq ${result.attestedThroughSeq}`,
      ],
    });
  },
});

interface SyncResult {
  readonly repoId: string;
  readonly cursor: { readonly logId: string; readonly seq: number };
  readonly appliedCount: number;
  readonly fingerprint: StateFingerprint;
  readonly attestedThroughSeq: number;
  readonly checkpoint?: BundleCheckpointResult;
}

interface Evidence {
  readonly requireCheckpoint: boolean;
  readonly expectedHeadFingerprint?: string;
}

/**
 * The checkpoints of a store that still describe the positions they are placed at, in a log that replaces the one of
 * the store. Under another numbering a position means something else, so none of them is kept.
 */
function stillPlaced(store: OpenStore | undefined, state: OpenStore["state"], { logId, seq }: SyncResult["cursor"]): readonly PlacedCheckpoint[] {
  if (!store || store.logId !== logId) return [];
  return store.checkpoints.filter(({ atSeq, checkpoint }) => {
    const at = atSeq <= seq ? stateFingerprintAt(state, atSeq) : undefined;
    return at?.ok === true && at.value.stateFingerprint === checkpoint.fingerprint.stateFingerprint;
  });
}

/** Builds the store from a full bundle. An existing one is replaced only by a log of the same repository. */
async function syncFull(context: Context, store: OpenStore | undefined, bytes: Uint8Array, evidence: Evidence): Promise<CliResult<SyncResult>> {
  const pin = store?.pinnedCheckpoint;
  const verified = await verifyFullBundle(bytes, {
    ...evidence,
    expectedId: context.globals.expectedId ?? store?.state.repoId,
    ...(pin ? { pinnedCheckpoint: pin } : {}),
  });
  if (!verified.ok) return verified;
  const { result, state, bundle } = verified.value;
  const missing = store?.state.durableOrder.find((digest) => !state.durableAt.has(digest));
  if (missing !== undefined) {
    return { ok: false, error: { code: "HeadMismatch", message: `The bundle lacks ${missing}, which is part of the history this store holds` } };
  }
  const held = new Set(store?.state.entries.keys());
  const { logId, toSeq, checkpoint } = result;
  const cursor = { logId, seq: toSeq };
  const committed = await commit(context, store, state, cursor, bundle, stillPlaced(store, state, cursor), checkpoint?.nextPin ?? pin);
  if (!committed.ok) return committed;
  const { repoId, fingerprint, attestedThroughSeq } = result;
  return ok({
    repoId,
    cursor: { logId, seq: toSeq },
    appliedCount: state.log.filter(({ digest }) => !held.has(digest)).length,
    fingerprint,
    attestedThroughSeq,
    ...(checkpoint ? { checkpoint } : {}),
  });
}

const CHANGED = "Another process changed the store while this command ran. Run the command again.";

/**
 * Saves what a verified bundle brought, unless another process changed the store since `store` was read. Blobs go
 * first, so the log never names one that is missing.
 */
async function commit(
  context: Context,
  store: OpenStore | undefined,
  state: OpenStore["state"],
  cursor: SyncResult["cursor"],
  bundle: DecodedBundle,
  earlier: readonly PlacedCheckpoint[],
  pin: CheckpointPin | undefined,
): Promise<CliResult<void>> {
  const paths = storePaths(context.globals.dir);
  const ready = await ensureStoreDirectories(paths);
  if (!ready.ok) return ready;
  const saved = await saveBlobs(paths, bundle.blobs);
  if (!saved.ok) return saved;
  const versions = new Map([...earlier, ...bundle.checkpoints].map(({ atSeq, checkpoint }) => [checkpoint.checkpointVersion, { atSeq, checkpoint }]));
  const checkpoints = [...versions.values()].sort((a, b) => a.checkpoint.checkpointVersion - b.checkpoint.checkpointVersion);
  return withStoreLock(paths, async (lock) => {
    const current = store ? await currentStore(store) : await readRegularFile(paths.log, "log");
    if (!current.ok) return current;
    if (current.value !== store || !(await lock.held())) return fail(current.value !== store ? CHANGED : LOCK_LOST);
    return writeStore(paths, state, {
      logId: cursor.logId,
      lastSeq: cursor.seq,
      mirror: true,
      checkpoints,
      ...(pin ? { pinnedCheckpoint: pin } : {}),
    });
  });
}

async function syncDelta(context: Context, store: OpenStore, bundle: DecodedBundle, evidence: Evidence): Promise<CliResult<SyncResult>> {
  const { state, logId, lastSeq, pinnedCheckpoint, blobs } = store;
  const replica = { state, cursor: { logId, seq: lastSeq }, ...(pinnedCheckpoint ? { pinnedCheckpoint } : {}) };
  const applied = await applyDelta(replica, bundle, { ...evidence, ...(bundle.header.blobs === "all" ? { blobs } : {}) });
  if (!applied.ok) return applied;
  const { result, replica: next } = applied.value;
  const committed = await commit(context, store, next.state, next.cursor, bundle, store.checkpoints, next.pinnedCheckpoint);
  return committed.ok ? ok(result) : committed;
}

export const sync = command({
  summary: "Pull new artifacts from a host or a bundle into the local store",
  usage: `sync [--require-checkpoint] [--expect-fingerprint <fingerprint>] [--full]   (with --remote <url> or --bundle <file>)`,
  options: { "require-checkpoint": "flag", "expect-fingerprint": "text", full: "flag" },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("sync takes no arguments, only options");
    const { io, globals } = context;
    const { remote, bundle, dir, expectedId } = globals;
    if (!remote && bundle === undefined) return fail("Name where to sync from: --remote <url> or --bundle <file>");
    const inspected = await inspectStore(dir, expectedId);
    if (!inspected.ok) return inspected;
    // `--full` also repairs a store whose header is damaged. Its log verified, so the new one still has to continue it.
    if (inspected.value?.damage && !values.full) return inspected.value.damage;
    const store = inspected.value?.store;
    // A store that numbers its own log is where its artifacts are written. A copy of another log would take its place.
    if (store && !store.mirror) {
      return fail(
        `The store "${store.paths.root}" numbers its own log, and sync would replace it with a read-only copy of another. Sync into a directory of its own: --dir ./replica`,
      );
    }
    const fingerprint = values["expect-fingerprint"];
    const evidence: Evidence = { requireCheckpoint: values["require-checkpoint"], ...(fingerprint !== undefined ? { expectedHeadFingerprint: fingerprint } : {}) };
    const wantsFull = values.full || !store;

    let bytes: CliResult<Uint8Array>;
    if (bundle !== undefined) {
      bytes = await readInput(io, bundle, "bundle");
    } else {
      const host = openHost(context);
      if (!host.ok) return host;
      const pinned = store?.pinnedCheckpoint?.checkpointVersion;
      const cursor = wantsFull
        ? {}
        : { sinceSeq: store.lastSeq, logId: store.logId, baseStateFingerprint: computeStateFingerprint(store.state).stateFingerprint };
      // A full bundle asks for the pinned checkpoint again, because a log that was numbered anew places it elsewhere.
      const after = pinned !== undefined && wantsFull ? pinned - 1 : pinned;
      bytes = await host.value.getBytes("/bundle", { ...cursor, checkpointsAfter: after });
    }
    if (!bytes.ok) return explainStale(bytes);
    const decoded = await decodeBundle(bytes.value);
    if (!decoded.ok) return decoded;
    const isDelta = decoded.value.header.mode === "delta";
    if (isDelta && !store) return fail("A delta needs a store to add to: sync a full bundle first");
    if (!isDelta && !wantsFull) return fail("This is a full bundle, which replaces the store: pass --full");
    const synced = isDelta ? await syncDelta(context, store!, decoded.value, evidence) : await syncFull(context, store, bytes.value, evidence);
    if (!synced.ok) return explainStale(synced);
    const { repoId, cursor, appliedCount, attestedThroughSeq } = synced.value;
    return ok({
      value: synced.value,
      lines: [
        `Synced ${repoId}: ${appliedCount} new artifacts, now at seq ${cursor.seq}`,
        `  stateFingerprint: ${synced.value.fingerprint.stateFingerprint}`,
        attestedThroughSeq === 0 ? "  Nothing here shows that the log is complete." : `  Complete through seq ${attestedThroughSeq}`,
      ],
    });
  },
});

/** Adds the way out of a stale cursor, which is to fetch the whole log again (§16.5). */
function explainStale<T>(result: CliResult<T>): CliResult<T> {
  if (result.ok || result.error.code !== "CursorStale") return result;
  const { error } = result;
  return { ok: false, error: { ...error, message: `${error.message}. Run \`bedstone sync --full\` to replace the store with a full, verified copy.` } };
}

interface ServedCheckpoint {
  readonly checkpoint: Checkpoint;
  readonly digest: string;
  readonly atSeq: number;
}

/** One page of `GET /checkpoints` (§21.1), which a store and a bundle answer in the same form. */
interface CheckpointPage {
  readonly checkpoints: readonly ServedCheckpoint[];
  readonly nextAfterVersion?: number;
}

async function serveCheckpoint({ atSeq, checkpoint }: PlacedCheckpoint): Promise<CliResult<ServedCheckpoint>> {
  const digest = await digestSigned(checkpoint);
  return digest.ok ? ok({ checkpoint, digest: digest.value, atSeq }) : digest;
}

export const checkpoint = command({
  summary: "Print the latest signed checkpoint, or those after a version",
  usage: "checkpoint [--after-version <version> [--limit <n>]]",
  options: { "after-version": "integer", limit: "integer" },
  async run(context, { "after-version": afterVersion, limit }, positionals): Promise<CliResult<Output>> {
    if (positionals.length > 0) return fail("checkpoint takes no arguments, only options");
    if (limit !== undefined && (afterVersion === undefined || limit < 1 || limit > 1000)) return fail("--limit takes 1 to 1000, with --after-version");
    // A verified copy of a host's log brings the checkpoints that the page is cut from.
    const reader = await openReader(context, afterVersion !== undefined ? { checkpointsAfter: afterVersion } : {});
    if (!reader.ok) return reader;
    if (afterVersion === undefined) {
      return answer<ServedCheckpoint>(reader.value, { path: "/checkpoint" }, ({ checkpoints }) => {
        const latest = checkpoints.at(-1);
        return latest ? serveCheckpoint(latest) : { ok: false, error: { code: "NotFound", message: "There is no checkpoint" } };
      });
    }
    return answer<CheckpointPage>(reader.value, { path: "/checkpoints", query: { afterVersion, limit } }, async ({ checkpoints }) => {
      const later = checkpointsAfter(checkpoints, afterVersion);
      const served: ServedCheckpoint[] = [];
      for (const placed of later.slice(0, limit ?? 100)) {
        const one = await serveCheckpoint(placed);
        if (!one.ok) return one;
        served.push(one.value);
      }
      const last = served.at(-1);
      return ok({ checkpoints: served, ...(last && later.length > served.length ? { nextAfterVersion: last.checkpoint.checkpointVersion } : {}) });
    });
  },
});
