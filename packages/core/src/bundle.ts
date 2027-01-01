import {
  decodeArtifactValue,
  decodeCanonical,
  decodeCheckpointValue,
  namedBlobs,
  type DecodedArtifact,
  type DecodedCheckpoint,
} from "./artifacts.js";
import { integer, isObject, object, oneOf, text, type Check } from "./checks.js";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeJcs,
  compareCodeUnits,
  digestSigned,
  sha256Hex,
  utf8LengthUpTo,
} from "./encoding.js";
import { err, invalid, ok, type PlainError, type Result } from "./errors.js";
import { LIMITS, digest, fingerprint, logId, repoId } from "./grammar.js";
import { canLackDurability, stateFingerprintAt, type RepositoryState, type VerifiedEntry } from "./state.js";
import { PROTOCOL_VERSION, type Artifact, type BlobSource, type Checkpoint } from "./types.js";

export interface BundleHeader {
  readonly type: "bundle";
  readonly version: typeof PROTOCOL_VERSION;
  readonly repoId: string;
  readonly logId: string;
  readonly mode: "full" | "delta";
  readonly fromSeq: number;
  readonly toSeq: number;
  readonly blobs: "all" | "none";
  readonly baseStateFingerprint?: string;
  readonly headStateFingerprint: string;
}

export interface BundledArtifact extends DecodedArtifact {
  readonly seq: number;
}

export interface BundledCheckpoint extends DecodedCheckpoint {
  readonly atSeq: number;
}

/** A bundle whose records, digests, counts, and blobs passed §16.3. Its artifacts are not verified yet. */
export interface DecodedBundle {
  readonly header: BundleHeader;
  readonly artifacts: readonly BundledArtifact[];
  readonly blobs: ReadonlyMap<string, Uint8Array>;
  readonly checkpoints: readonly BundledCheckpoint[];
}

export interface DecodeBundleOptions {
  /**
   * The longest record to hold in memory, in bytes without its line feed. A longer one is
   * `PayloadTooLarge`, as soon as that is known. Defaults to 64 MiB (§16.3).
   */
  readonly maxRecordBytes?: number;
}

const DEFAULT_MAX_RECORD_BYTES = 67_108_864;
/** No canonical record other than a blob record is longer: a manifest, and room for the record around it. */
const MAX_PLAIN_RECORD_BYTES = LIMITS.manifestBytes + 1024;
/** How every canonical blob record begins, and no other record. */
const BLOB_RECORD_START = '{"bytes":';

const anyText: Check = text("a string", () => true);
const anyObject: Check = (value, path) => (isObject(value) ? undefined : { path, message: "Expected an object" });
const seq: Check = integer(1);

const headerMembers = {
  type: oneOf(["bundle"]),
  version: oneOf([PROTOCOL_VERSION]),
  repoId,
  logId,
  toSeq: integer(),
  blobs: oneOf(["all", "none"]),
  headStateFingerprint: fingerprint,
};
const fullHeader: Check = object({ ...headerMembers, mode: oneOf(["full"]), fromSeq: integer(0, 0) });
const deltaHeader: Check = object({
  ...headerMembers,
  mode: oneOf(["delta"]),
  fromSeq: seq,
  baseStateFingerprint: fingerprint,
});

const RECORDS = {
  artifact: object({ type: anyText, seq, digest, manifest: anyObject }),
  blob: object({ type: anyText, sha256: digest, size: integer(), bytes: anyText }),
  checkpoint: object({ type: anyText, atSeq: integer(), digest, checkpoint: anyObject }),
  end: object({
    type: anyText,
    artifactCount: integer(),
    blobCount: integer(),
    checkpointCount: integer(),
    toSeq: integer(),
  }),
} as const;
type RecordType = keyof typeof RECORDS;
const RECORD_ORDER: readonly RecordType[] = ["artifact", "blob", "checkpoint", "end"];

function rejectRecord(message: string): { readonly ok: false; readonly error: PlainError } {
  return err(invalid(message));
}

function checkRecordShape(check: Check, value: unknown): PlainError | undefined {
  const found = check(value, "$");
  return found && invalid(found.message, found.path);
}

/** Decodes a bundle one line at a time, so that the first failure in stream order is the result (§16.3). */
class BundleDecoder {
  private header: BundleHeader | undefined;
  private readonly artifacts: BundledArtifact[] = [];
  private readonly blobs = new Map<string, Uint8Array>();
  private readonly checkpoints: BundledCheckpoint[] = [];
  private lastBlob = "";
  private stage = 0;
  private end: { artifactCount: number; blobCount: number; checkpointCount: number; toSeq: number } | undefined;

  async line(input: string | Uint8Array): Promise<Result<void>> {
    if (input.length === 0) return err({ code: "DigestMismatch", message: "A bundle has no empty lines" });
    const decoded = decodeCanonical(input, Number.POSITIVE_INFINITY);
    if (!decoded.ok) return decoded;
    const { value, bytes } = decoded.value;
    if (!isObject(value)) return rejectRecord("A bundle record is a JSON object");
    if (!this.header) return this.readHeader(value);
    const type = value["type"] as RecordType;
    const place = RECORD_ORDER.indexOf(type);
    if (place === -1) return rejectRecord("Unknown record type");
    if (place < this.stage || this.end) return rejectRecord(`A ${type} record is out of place`);
    this.stage = place;
    const shape = checkRecordShape(RECORDS[type], value);
    if (shape) return err(shape);
    // The record passed its shape, so each member has the type the reader expects.
    const record = value as never;
    switch (type) {
      case "artifact":
        return this.readArtifact(record, bytes, this.header);
      case "blob":
        return this.readBlob(record);
      case "checkpoint":
        return this.readCheckpoint(record, bytes, this.header);
      case "end":
        this.end = record;
        return this.checkLastCheckpoint(this.header);
    }
  }

  private readHeader(value: Readonly<Record<string, unknown>>): Result<void> {
    const shape = checkRecordShape(value["mode"] === "delta" ? deltaHeader : fullHeader, value);
    if (shape) return err(shape);
    const header = value as unknown as BundleHeader;
    if (header.fromSeq > header.toSeq) return rejectRecord("fromSeq is after toSeq");
    this.header = header;
    return ok(undefined);
  }

  private async readArtifact(
    record: { readonly seq: number; readonly digest: string; readonly manifest: object },
    lineBytes: number,
    header: BundleHeader,
  ): Promise<Result<void>> {
    if (record.seq > header.toSeq || record.seq <= (this.artifacts.at(-1)?.seq ?? 0)) {
      return rejectRecord("An artifact seq is out of order or after toSeq");
    }
    const decoded = await decodeArtifactValue(record.manifest, manifestBytes(record, "manifest", lineBytes), record.digest);
    if (!decoded.ok) return decoded;
    const { artifact } = decoded.value;
    if (header.mode === "delta" && record.seq <= header.fromSeq && !canLackDurability(artifact)) {
      return rejectRecord(`This ${artifact.kind} cannot be a prerequisite`);
    }
    this.artifacts.push({ ...decoded.value, seq: record.seq });
    return ok(undefined);
  }

  private async readBlob(record: { readonly sha256: string; readonly size: number; readonly bytes: string }): Promise<Result<void>> {
    if (record.sha256 <= this.lastBlob) return rejectRecord("Blob records are not in order");
    this.lastBlob = record.sha256;
    const bytes = base64UrlToBytes(record.bytes);
    if (!bytes.ok) return bytes;
    if (bytes.value.length !== record.size || (await sha256Hex(bytes.value)) !== record.sha256) {
      return err({ code: "DigestMismatch", message: `The bytes of blob ${record.sha256} do not match it` });
    }
    this.blobs.set(record.sha256, bytes.value);
    return ok(undefined);
  }

  private async readCheckpoint(
    record: { readonly atSeq: number; readonly digest: string; readonly checkpoint: object },
    lineBytes: number,
    header: BundleHeader,
  ): Promise<Result<void>> {
    if (record.atSeq > header.toSeq) return rejectRecord("A checkpoint describes a position after toSeq");
    const decoded = await decodeCheckpointValue(
      record.checkpoint,
      manifestBytes(record, "checkpoint", lineBytes),
      record.digest,
    );
    const previous = this.checkpoints.at(-1)?.checkpoint.checkpointVersion;
    const version = (record.checkpoint as Partial<Checkpoint>).checkpointVersion;
    if (previous !== undefined && version !== previous + 1) return rejectRecord("Checkpoint versions are not consecutive");
    if (!decoded.ok) return decoded;
    this.checkpoints.push({ ...decoded.value, atSeq: record.atSeq });
    return ok(undefined);
  }

  private checkLastCheckpoint(header: BundleHeader): Result<void> {
    const last = this.checkpoints.at(-1);
    return last && last.atSeq < header.fromSeq
      ? rejectRecord("The checkpoint describes a position before fromSeq")
      : ok(undefined);
  }

  /** Steps 6 and 7 of §16.3. */
  finish(): Result<DecodedBundle> {
    const { header, end, artifacts, blobs, checkpoints } = this;
    const complete =
      header &&
      end &&
      end.artifactCount === artifacts.length &&
      end.blobCount === blobs.size &&
      end.checkpointCount === checkpoints.length &&
      end.toSeq === header.toSeq;
    if (!complete) return truncated("The bundle has no end record that matches its records");
    const named = new Set(artifacts.flatMap(({ artifact }) => namedBlobs(artifact).map(({ sha256 }) => sha256)));
    for (const sha256 of blobs.keys()) {
      if (header.blobs === "none" || !named.has(sha256)) return rejectRecord(`No artifact in the bundle names blob ${sha256}`);
    }
    if (header.blobs === "all") {
      const [sha256] = [...named].filter((name) => !blobs.has(name)).sort(compareCodeUnits);
      if (sha256 !== undefined) return err({ code: "BlobUnavailable", message: `The bundle lacks blob ${sha256}`, sha256 });
    }
    return ok({ header, artifacts, blobs, checkpoints });
  }
}

function truncated(message: string): { readonly ok: false; readonly error: PlainError } {
  return err({ code: "BundleTruncated", message });
}

/** The canonical size of the object a record wraps: the line without the canonical form around it. */
function manifestBytes(record: object, member: string, lineBytes: number): number {
  const wrapper = canonicalizeJcs({ ...record, [member]: null });
  return wrapper.ok ? lineBytes - (wrapper.value.length - "null".length) : lineBytes;
}

const LINE_FEED = 0x0a;

/** Step 1 of §16.3: whether a record, or the part of it that has arrived, is too long to read. */
function checkRecordLength(start: string, bytes: number, maxRecordBytes: number): PlainError | undefined {
  const isPlain = start !== BLOB_RECORD_START && MAX_PLAIN_RECORD_BYTES <= maxRecordBytes;
  if (bytes <= (isPlain ? MAX_PLAIN_RECORD_BYTES : maxRecordBytes)) return undefined;
  return isPlain
    ? invalid(`A record other than a blob is at most ${MAX_PLAIN_RECORD_BYTES} bytes`)
    : { code: "PayloadTooLarge", message: `A bundle record is larger than ${maxRecordBytes} bytes` };
}

/** The bytes of a line that has not ended yet. It never holds more than a record may have. */
class PendingLine {
  private parts: Uint8Array[] = [];
  private start = "";
  private length = 0;

  constructor(private readonly maxRecordBytes: number) {}

  get isEmpty(): boolean {
    return this.length === 0;
  }

  /** Adds the next bytes, which stay the caller's until `take` unless `copy` is set. */
  add(part: Uint8Array, { copy }: { readonly copy: boolean }): PlainError | undefined {
    for (let i = 0; i < part.length && this.start.length < BLOB_RECORD_START.length; i++) {
      this.start += String.fromCharCode(part[i]!);
    }
    this.length += part.length;
    const tooLong = checkRecordLength(this.start, this.length, this.maxRecordBytes);
    if (!tooLong && part.length > 0) this.parts.push(copy ? part.slice() : part);
    return tooLong;
  }

  take(): Uint8Array {
    const line = join(this.parts);
    this.parts = [];
    this.start = "";
    this.length = 0;
    return line;
  }
}

/**
 * Decodes a bundle (§16.3). Chunks may split the stream anywhere, including inside a character: the
 * result is the same for a whole bundle and for the same bytes in pieces.
 */
export async function decodeBundle(
  source: string | Uint8Array | AsyncIterable<Uint8Array>,
  options: DecodeBundleOptions = {},
): Promise<Result<DecodedBundle>> {
  const { maxRecordBytes = DEFAULT_MAX_RECORD_BYTES } = options;
  const malformed = seq(maxRecordBytes, "maxRecordBytes");
  if (malformed) return err(invalid(malformed.message, malformed.path));
  const decoder = new BundleDecoder();
  const unterminated = truncated("The bundle does not end with a line feed");
  if (typeof source === "string") {
    const checkLine = (line: string): PlainError | undefined =>
      checkRecordLength(line.slice(0, BLOB_RECORD_START.length), utf8LengthUpTo(line, maxRecordBytes), maxRecordBytes);
    let start = 0;
    for (let at = source.indexOf("\n"); at !== -1; at = source.indexOf("\n", start)) {
      const line = source.slice(start, at);
      const tooLong = checkLine(line);
      if (tooLong) return err(tooLong);
      const read = await decoder.line(line);
      if (!read.ok) return read;
      start = at + 1;
    }
    if (start === source.length && start > 0) return decoder.finish();
    const tooLong = checkLine(source.slice(start));
    return tooLong ? err(tooLong) : unterminated;
  }
  const pending = new PendingLine(maxRecordBytes);
  let sawLine = false;
  for await (const chunk of source instanceof Uint8Array ? [source] : source) {
    let start = 0;
    for (let at = chunk.indexOf(LINE_FEED); at !== -1; at = chunk.indexOf(LINE_FEED, start)) {
      const tooLong = pending.add(chunk.subarray(start, at), { copy: false });
      if (tooLong) return err(tooLong);
      const read = await decoder.line(pending.take());
      if (!read.ok) return read;
      sawLine = true;
      start = at + 1;
    }
    const tooLong = pending.add(chunk.subarray(start), { copy: true });
    if (tooLong) return err(tooLong);
  }
  return sawLine && pending.isEmpty ? decoder.finish() : unterminated;
}

function join(parts: readonly Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0]!;
  const out = new Uint8Array(parts.reduce((total, { length }) => total + length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** A checkpoint together with the position it describes, which is host metadata (§15.1). */
export interface PlacedCheckpoint {
  readonly atSeq: number;
  readonly checkpoint: Checkpoint;
}

export interface EncodeBundleOptions {
  readonly logId: string;
  /**
   * The exporter's `lastSeq`. Defaults to the `seq` of the last artifact it holds. It can be greater, because
   * collection removes artifacts from the end of a log too (§13.3), and never less: that is `InvalidManifest`.
   */
  readonly toSeq?: number;
  /** Cuts a delta from this cursor. Omit it, or pass 0, for a full bundle (§16.6). */
  readonly sinceSeq?: number;
  /** The requester's fingerprint at `sinceSeq`. A delta requires it. */
  readonly baseStateFingerprint?: string;
  /** Where blobs are read from, or "none" to leave them out. */
  readonly blobs: BlobSource | "none";
  /** In `checkpointVersion` order, the offered checkpoint last. */
  readonly checkpoints?: readonly PlacedCheckpoint[];
}

/** What an artifact points at that may not be durable, which a replica has to hold before it. */
function stagesNamedBy(artifact: Artifact): readonly string[] {
  if (artifact.kind === "approval") return [artifact.targetDigest];
  if (artifact.kind === "record") return artifact.targetDigests;
  return "sourceStages" in artifact ? (artifact.sourceStages ?? []) : [];
}

/** The artifacts of a delta: everything after the cursor, and its prerequisites (§16.2). */
function selectDelta(state: RepositoryState, sinceSeq: number): readonly VerifiedEntry[] {
  /** What a replica at the cursor may lack: everything logged by then that was not durable then. */
  const open = new Map<string, VerifiedEntry>();
  /** The approvals and ephemeral records among those, by the stages they are about. */
  const about = new Map<string, string[]>();
  const wanted: string[] = [];
  for (const entry of state.log) {
    const { seq: at, digest: name, artifact } = entry;
    if (at > sinceSeq) {
      wanted.push(...stagesNamedBy(artifact));
      continue;
    }
    const durableAt = state.durableAt.get(name);
    if (durableAt !== undefined && state.log[durableAt]!.seq <= sinceSeq) continue;
    open.set(name, entry);
    if (durableAt !== undefined) wanted.push(name);
    if (artifact.kind === "stage") continue;
    for (const stage of stagesNamedBy(artifact)) {
      const names = about.get(stage);
      if (names) names.push(name);
      else about.set(stage, [name]);
    }
  }
  const needed = new Set<string>();
  for (let name = wanted.pop(); name !== undefined; name = wanted.pop()) {
    const entry = open.get(name);
    if (!entry || needed.has(name)) continue;
    needed.add(name);
    wanted.push(...stagesNamedBy(entry.artifact), ...(about.get(name) ?? []));
  }
  return state.log.filter((entry) => entry.seq > sinceSeq || needed.has(entry.digest));
}

/** Encodes a full or delta bundle as a sequence of lines, each ending in a line feed (§16.2). */
export async function* encodeBundleLines(
  state: RepositoryState,
  options: EncodeBundleOptions,
): AsyncGenerator<Result<string>, void, undefined> {
  const { blobs, checkpoints = [], sinceSeq = 0 } = options;
  const lastHeld = state.log.at(-1)!.seq;
  const toSeq = options.toSeq ?? lastHeld;
  // A header that ends before the last artifact would describe an earlier state than the records lead to.
  if (toSeq < lastHeld) return yield err(invalid(`toSeq is before seq ${lastHeld}, the last artifact of the log`, "toSeq"));
  const isDelta = sinceSeq !== 0;
  const head = stateFingerprintAt(state, toSeq);
  if (!head.ok) return yield head;
  if (isDelta) {
    if (options.baseStateFingerprint === undefined) return yield rejectRecord("A delta request needs baseStateFingerprint");
    if (sinceSeq > toSeq) return yield err({ code: "CursorStale", message: "The cursor is after the end of the log" });
    const base = stateFingerprintAt(state, sinceSeq);
    if (!base.ok) return yield base;
    if (base.value.stateFingerprint !== options.baseStateFingerprint) {
      return yield err({ code: "CursorStale", message: "The state at the cursor is not the requester's" });
    }
  }
  const line = (record: object): Result<string> => {
    const canonical = canonicalizeJcs(record);
    return canonical.ok ? ok(`${canonical.value}\n`) : canonical;
  };
  const header: BundleHeader = {
    type: "bundle",
    version: PROTOCOL_VERSION,
    repoId: state.repoId,
    logId: options.logId,
    mode: isDelta ? "delta" : "full",
    fromSeq: sinceSeq,
    toSeq,
    blobs: blobs === "none" ? "none" : "all",
    ...(isDelta ? { baseStateFingerprint: options.baseStateFingerprint! } : {}),
    headStateFingerprint: head.value.stateFingerprint,
  };
  const badHeader = checkRecordShape(isDelta ? deltaHeader : fullHeader, header);
  if (badHeader) return yield err(badHeader);
  yield line(header);

  const entries = isDelta ? selectDelta(state, sinceSeq) : state.log;
  for (const { seq: at, digest: digestValue, artifact } of entries) {
    yield line({ type: "artifact", seq: at, digest: digestValue, manifest: artifact });
  }

  const named = blobs === "none" ? [] : entries.flatMap(({ artifact }) => namedBlobs(artifact).map(({ sha256 }) => sha256));
  const distinct = [...new Set(named)].sort(compareCodeUnits);
  for (const sha256 of distinct) {
    const bytes = await (blobs as BlobSource).get(sha256);
    if (!bytes) return yield err({ code: "BlobUnavailable", message: `Blob ${sha256} is not available`, sha256 });
    yield line({ type: "blob", sha256, size: bytes.length, bytes: bytesToBase64Url(bytes) });
  }

  for (const { atSeq, checkpoint } of checkpoints) {
    const digestValue = await digestSigned(checkpoint);
    if (!digestValue.ok) return yield digestValue;
    yield line({ type: "checkpoint", atSeq, digest: digestValue.value, checkpoint });
  }
  yield line({
    type: "end",
    artifactCount: entries.length,
    blobCount: distinct.length,
    checkpointCount: checkpoints.length,
    toSeq,
  });
}

/** Encodes a full or delta bundle as one string (§16.2). */
export async function encodeBundle(state: RepositoryState, options: EncodeBundleOptions): Promise<Result<string>> {
  const lines: string[] = [];
  for await (const line of encodeBundleLines(state, options)) {
    if (!line.ok) return line;
    lines.push(line.value);
  }
  return ok(lines.join(""));
}
