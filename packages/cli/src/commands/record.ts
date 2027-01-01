import { basename } from "node:path";
import {
  laneKey,
  ok,
  pinsOf,
  sha256Hex,
  type Attachment,
  type ExternalTarget,
  type JsonValue,
  type RecordArtifact,
} from "@bedstone/core";
import { command } from "../args.js";
import type { CliIo } from "../context.js";
import { parseJsonObject, readInput, readJsonInput } from "../files.js";
import { resolveDigest, resolveDigests } from "../repo.js";
import { fail, type CliResult } from "../result.js";
import { DELEGATED_SIGNING, SIGNING_USAGE, commonMembers, openForWrite, write, type ArtifactDraft } from "../write.js";
import { splitArtifactName } from "./init.js";

function readExternalTargets(items: readonly string[]): CliResult<readonly ExternalTarget[]> {
  const targets: ExternalTarget[] = [];
  for (const item of items) {
    const [repoId, digest] = splitArtifactName(item);
    if (digest === undefined) return fail(`--external-target takes <repoId>/<digest>, not "${item}"`);
    targets.push({ repoId, digest });
  }
  return ok(targets);
}

/** Reads a payload from a file, from standard input (`-`), or from JSON on the command line. */
async function readPayload(io: CliIo, payload: string | undefined): Promise<CliResult<Readonly<Record<string, JsonValue>>>> {
  if (payload === undefined) return ok({});
  return payload.trimStart().startsWith("{")
    ? parseJsonObject(new TextEncoder().encode(payload), "payload")
    : readJsonInput(io, payload, "payload");
}

async function readAttachments(
  io: CliIo,
  items: readonly string[],
): Promise<CliResult<{ readonly attachments: readonly Attachment[]; readonly blobs: ReadonlyMap<string, Uint8Array> }>> {
  const attachments: Attachment[] = [];
  const blobs = new Map<string, Uint8Array>();
  for (const item of items) {
    const at = item.indexOf("=");
    const path = at > 0 ? item.slice(at + 1) : item;
    const bytes = await readInput(io, path, "attachment");
    if (!bytes.ok) return bytes;
    const sha256 = await sha256Hex(bytes.value);
    blobs.set(sha256, bytes.value);
    attachments.push({ sha256, size: bytes.value.length, name: at > 0 ? item.slice(0, at) : basename(path) });
  }
  return ok({ attachments, blobs });
}

export const record = command({
  summary: "Append a signed record: a note, an alert, a tag, a receipt",
  usage: `record --topic <topic> [--payload <file|json>] [--schema <name>] [--series <series> [--prev <digest>]]
       [--target <digest>]... [--external-target <repoId>/<digest>]... [--ephemeral]
       [--attach [<name>=]<file>]... [--delegation <digest>] ${SIGNING_USAGE}`,
  options: {
    ...DELEGATED_SIGNING,
    topic: "text",
    payload: "text",
    schema: "text",
    series: "text",
    prev: "text",
    target: "csv",
    "external-target": "csv",
    ephemeral: "flag",
    attach: "list",
  },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("record takes no arguments, only options");
    const { topic, series, schema } = values;
    if (topic === undefined) return fail("Name the topic of the record with --topic");
    const payload = await readPayload(context.io, values.payload);
    if (!payload.ok) return payload;
    const external = readExternalTargets(values["external-target"] ?? []);
    if (!external.ok) return external;
    const attached = await readAttachments(context.io, values.attach);
    if (!attached.ok) return attached;
    const opened = await openForWrite(context);
    if (!opened.ok) return opened;
    const repo = opened.value;
    const { state } = repo;
    const targetDigests = await resolveDigests({ repo }, values.target ?? []);
    if (!targetDigests.ok) return targetDigests;
    const laneHead = series !== undefined ? state.lanes.get(laneKey(topic, series))?.head : undefined;
    const prev = values.prev !== undefined ? await resolveDigest({ repo }, values.prev) : ok(laneHead);
    if (!prev.ok) return prev;
    const { attachments, blobs } = attached.value;
    const draft: ArtifactDraft & { readonly kind: "record" } = {
      ...commonMembers(context, repo, values["signed-at"]),
      kind: "record",
      topic,
      ...(schema !== undefined ? { schema } : {}),
      ...(series !== undefined ? { series } : {}),
      ...(prev.value !== undefined ? { prevRecordDigest: prev.value } : {}),
      targetDigests: targetDigests.value,
      ...(values.ephemeral ? { ephemeral: true as const } : {}),
      ...(external.value.length > 0 ? { externalTargets: external.value } : {}),
      payload: payload.value,
      ...(attachments.length > 0 ? { attachments } : {}),
    };
    const pins = pinsOf(state, draft as unknown as RecordArtifact);
    for (const pin of pins) {
      context.warn(`Warning: this record pins ${pin}, which makes it permanent and needs a pin role. Use --ephemeral for a record that lives as long as the stage.`);
    }
    return write(context, repo, values, draft, blobs, {
      topic,
      ...(series !== undefined ? { series } : {}),
      ...(prev.value !== undefined ? { prevRecordDigest: prev.value } : {}),
      targetDigests: targetDigests.value,
      pins,
    });
  },
});
