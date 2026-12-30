import {
  err,
  FORMAT_VERSION,
  ok,
  TICKET_STATUSES,
  type BedstoneError,
  type Result,
  type TicketDeltaManifestUnsigned,
  type TicketFieldValue,
  type TicketStatus,
} from "@bedstone/core";
import { resolveArtifactDigestPrefix, type CliIo } from "../io.js";
import { fetchRemoteStateWithoutTrees } from "../remote.js";
import {
  loadRepoForRead,
  loadRepoForWrite,
  mergeGlobalOptions,
  parseCommaOrRepeatList,
  parseCommandArgs,
  parseIntFlag,
  parseStringList,
  signAndCommitArtifact,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

const STATUS_SET = new Set<string>(TICKET_STATUSES);

function parseFieldAssignments(
  rawFields: readonly string[],
): Result<Record<string, TicketFieldValue>, BedstoneError> {
  const fields: Record<string, TicketFieldValue> = {};
  for (const item of rawFields) {
    const eq = item.indexOf("=");
    if (eq <= 0) {
      return err({
        code: "InvalidManifest",
        message: `Invalid --field "${item}" (expected key=value)`,
      });
    }
    const key = item.slice(0, eq).trim();
    const valStr = item.slice(eq + 1);
    if (key.length === 0) {
      return err({
        code: "InvalidManifest",
        message: `Empty field key in --field "${item}"`,
      });
    }
    if (valStr === "null") {
      fields[key] = null;
    } else if (valStr === "true") {
      fields[key] = true;
    } else if (valStr === "false") {
      fields[key] = false;
    } else if (/^-?\d+(\.\d+)?$/.test(valStr) && Number.isFinite(Number(valStr))) {
      fields[key] = Number(valStr);
    } else {
      fields[key] = valStr;
    }
  }
  return ok(fields);
}

export async function runTicketsCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const first = args[0];
  let sub = "list";
  let rest = args;
  if (first === "list" || first === "show" || first === "add" || first === "update") {
    sub = first;
    rest = args.slice(1);
  }

  if (sub === "list") {
    const parsed = parseCommandArgs(rest, {
      status: { type: "string" },
    });
    if (!parsed.ok) return parsed;
    const { values } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);
    const statusFilter =
      typeof values["status"] === "string" ? values["status"] : undefined;
    if (statusFilter !== undefined && !STATUS_SET.has(statusFilter)) {
      return err({
        code: "InvalidManifest",
        message: `Unknown ticket status "${statusFilter}" (expected: ${TICKET_STATUSES.join(", ")})`,
      });
    }

    let bedstoneId: string;
    let ticketMap: Readonly<Record<string, import("@bedstone/core").TicketProjection>>;
    if (globals.remote && globals.expectedBedstoneId === undefined) {
      const st = await fetchRemoteStateWithoutTrees(globals.remote, io);
      if (st.status === "error") return err(st.error);
      if (st.status === "ok") {
        bedstoneId = st.value.bedstoneId;
        ticketMap = st.value.tickets;
      } else {
        const loaded = await loadRepoForRead(globals, io);
        if (!loaded.ok) return loaded;
        bedstoneId = loaded.value.state.bedstoneId;
        ticketMap = loaded.value.state.tickets;
      }
    } else {
      const loaded = await loadRepoForRead(globals, io);
      if (!loaded.ok) return loaded;
      bedstoneId = loaded.value.state.bedstoneId;
      ticketMap = loaded.value.state.tickets;
    }

    let tickets = Object.values(ticketMap).sort((a, b) =>
      a.ticketId.localeCompare(b.ticketId),
    );
    if (statusFilter !== undefined) {
      tickets = tickets.filter((t) => t.status === statusFilter);
    }

    const data = {
      bedstoneId,
      count: tickets.length,
      tickets,
    };
    const human =
      tickets.length === 0
        ? "(no tickets)"
        : tickets
            .map(
              (t) =>
                `${t.ticketId} [${t.status}] ${t.title || "(untitled)"} (deltas=${t.deltas.length}, comments=${t.comments.length})`,
            )
            .join("\n");
    return ok({ data, human });
  }

  if (sub === "show") {
    const parsed = parseCommandArgs(rest, {
      id: { type: "string" },
    });
    if (!parsed.ok) return parsed;
    const { values, positionals } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);
    const ticketId =
      typeof values["id"] === "string" ? values["id"] : positionals[0];
    if (!ticketId) {
      return err({
        code: "InvalidManifest",
        message: "tickets show requires a <ticket_id>",
      });
    }
    const loaded = await loadRepoForRead(globals, io);
    if (!loaded.ok) return loaded;
    const ticket = loaded.value.state.tickets[ticketId];
    if (!ticket) {
      return err({
        code: "BindingMismatch",
        message: `Ticket "${ticketId}" not found`,
        actual: ticketId,
      });
    }
    const data = {
      bedstoneId: loaded.value.state.bedstoneId,
      ticket,
    };
    const lines = [
      `Ticket ${ticket.ticketId} [${ticket.status}]`,
      `  title:    ${ticket.title}`,
      `  deltas:   ${ticket.deltas.length}`,
      ...(Object.keys(ticket.fields).length > 0
        ? [`  fields:   ${JSON.stringify(ticket.fields)}`]
        : []),
      ...(ticket.linkedDigests.length > 0
        ? [`  linked:   ${ticket.linkedDigests.join(", ")}`]
        : []),
      ...(ticket.delegation
        ? [
            `  delegation: issuer=${ticket.delegation.issuerId} delegate=${ticket.delegation.delegateId} cert=${ticket.delegation.certDigest.slice(0, 12)}`,
          ]
        : []),
      ...ticket.comments.map(
        (c) =>
          `  comment (${c.authorIds.join(",")}${c.delegation ? ` via ${c.delegation.issuerId}` : ""}): ${c.body}`,
      ),
    ];
    return ok({ data, human: lines.join("\n") });
  }

  // add | update
  const parsed = parseCommandArgs(rest, {
    id: { type: "string" },
    title: { type: "string" },
    status: { type: "string" },
    comment: { type: "string", short: "m" },
    field: { type: "string", multiple: true },
    link: { type: "string", multiple: true },
    key: { type: "string", multiple: true },
    cert: { type: "string" },
    "signature-file": { type: "string", multiple: true },
    parent: { type: "string" },
    "policy-ref": { type: "string" },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;
  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const ticketId =
    typeof values["id"] === "string" ? values["id"] : positionals[0];
  if (!ticketId) {
    return err({
      code: "InvalidManifest",
      message: `tickets ${sub} requires --id <ticket_id> or positional <ticket_id>`,
    });
  }

  const title = typeof values["title"] === "string" ? values["title"] : undefined;
  const statusRaw =
    typeof values["status"] === "string" ? values["status"] : undefined;
  if (statusRaw !== undefined && !STATUS_SET.has(statusRaw)) {
    return err({
      code: "InvalidManifest",
      message: `Invalid ticket status "${statusRaw}" (expected: ${TICKET_STATUSES.join(", ")})`,
    });
  }
  const status = (statusRaw ?? (sub === "add" ? "open" : undefined)) as
    | TicketStatus
    | undefined;
  const comment =
    typeof values["comment"] === "string" ? values["comment"] : undefined;

  const fieldsRes = parseFieldAssignments(parseStringList(values["field"]));
  if (!fieldsRes.ok) return fieldsRes;
  const fields =
    Object.keys(fieldsRes.value).length > 0 ? fieldsRes.value : undefined;

  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;

  const repoRes = await loadRepoForWrite(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;

  const linkInputs = parseCommaOrRepeatList(values["link"]);
  const linkedDigests: string[] = [];
  for (const link of linkInputs) {
    const resolved = resolveArtifactDigestPrefix(state, link);
    if (!resolved.ok) return resolved.error ? err(resolved.error) : err({ code: "BindingMismatch", message: "Invalid link digest" });
    linkedDigests.push(resolved.digest);
  }

  let parentDigest = state.refs["main"] ?? state.inceptionDigest;
  if (typeof values["parent"] === "string") {
    const resolved = resolveArtifactDigestPrefix(state, values["parent"]);
    if (!resolved.ok) return err(resolved.error);
    parentDigest = resolved.digest;
  }

  if (
    title === undefined &&
    status === undefined &&
    fields === undefined &&
    linkedDigests.length === 0 &&
    comment === undefined
  ) {
    return err({
      code: "InvalidManifest",
      message:
        "ticket_delta requires at least one of --title, --status, --field, --link, or --comment",
    });
  }

  let policyRef = state.activePolicyDigest;
  if (typeof values["policy-ref"] === "string") {
    const resolvedPolicy = resolveArtifactDigestPrefix(
      state,
      values["policy-ref"],
    );
    if (!resolvedPolicy.ok) return err(resolvedPolicy.error);
    policyRef = resolvedPolicy.digest;
  }

  const existingTicket = Object.hasOwn(state.tickets, ticketId)
    ? state.tickets[ticketId]
    : undefined;
  const prevTicketDelta = existingTicket
    ? (existingTicket.lastDeltaDigest ??
      existingTicket.deltas[existingTicket.deltas.length - 1])
    : undefined;

  const unsigned: TicketDeltaManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "ticket_delta",
    bedstone_id: state.bedstoneId,
    policy_ref: policyRef,
    parents: [parentDigest],
    signed_at: signedAtRes.value ?? io.now(),
    ticket_id: ticketId,
    ...(prevTicketDelta !== undefined ? { prev_ticket_delta: prevTicketDelta } : {}),
    ...(title !== undefined ? { title } : {}),
    ...(status !== undefined ? { status } : {}),
    ...(fields !== undefined ? { fields } : {}),
    ...(linkedDigests.length > 0 ? { linked_digests: linkedDigests } : {}),
    ...(comment !== undefined ? { comment } : {}),
  };

  const committed = await signAndCommitArtifact({
    unsigned,
    keySpecs: parseCommaOrRepeatList(values["key"]),
    signatureFiles: parseStringList(values["signature-file"]),
    ...(typeof values["cert"] === "string" ? { certPath: values["cert"] } : {}),
    repo,
    globals,
    io,
  });
  if (!committed.ok) return committed;

  const updatedTicket = committed.value.state.tickets[ticketId]!;
  const data = {
    bedstoneId: state.bedstoneId,
    digest: committed.value.digest,
    ticketId,
    signers: committed.value.signers,
    ...(committed.value.delegation !== undefined
      ? { delegation: committed.value.delegation }
      : {}),
    ticket: updatedTicket,
  };
  const human = `Appended ticket_delta ${committed.value.digest} for ${ticketId} [${updatedTicket.status}]`;
  return ok({ data, human });
}
