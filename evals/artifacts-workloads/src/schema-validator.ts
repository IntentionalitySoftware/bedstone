import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import type { SignedArtifact } from "../../../packages/core/dist/index.js";
import { REPO_ROOT } from "./helpers.ts";

export interface JsonSchemaNode {
  readonly $ref?: string;
  readonly type?: string;
  readonly const?: unknown;
  readonly enum?: readonly unknown[];
  readonly pattern?: string;
  readonly minimum?: number;
  readonly minLength?: number;
  readonly minItems?: number;
  readonly uniqueItems?: boolean;
  readonly minProperties?: number;
  readonly required?: readonly string[];
  readonly properties?: Readonly<Record<string, JsonSchemaNode>>;
  readonly additionalProperties?: boolean | JsonSchemaNode;
  readonly items?: JsonSchemaNode;
  readonly oneOf?: readonly JsonSchemaNode[];
}

export interface BedstoneToolsCatalog {
  readonly $schema: string;
  readonly $id: string;
  readonly title: string;
  readonly version: string;
  readonly $defs: Readonly<Record<string, JsonSchemaNode>>;
  readonly tools: readonly {
    readonly name: string;
    readonly description: string;
    readonly inputSchema: JsonSchemaNode;
  }[];
}

export async function loadToolsCatalog(): Promise<BedstoneToolsCatalog> {
  const catalogPath = resolve(REPO_ROOT, "packages/core/tools.json");
  const raw = await readFile(catalogPath, "utf8");
  return JSON.parse(raw) as BedstoneToolsCatalog;
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    return a.every((v, i) => deepEqual(v, b[i]));
  }
  if (typeof a === "object" && typeof b === "object") {
    const ka = Object.keys(a as Record<string, unknown>).sort();
    const kb = Object.keys(b as Record<string, unknown>).sort();
    if (ka.length !== kb.length) return false;
    return ka.every(
      (k, i) =>
        k === kb[i] &&
        deepEqual(
          (a as Record<string, unknown>)[k],
          (b as Record<string, unknown>)[k],
        ),
    );
  }
  return false;
}

function resolveRef(
  ref: string,
  defs: Readonly<Record<string, JsonSchemaNode>>,
): JsonSchemaNode {
  const prefix = "#/$defs/";
  if (!ref.startsWith(prefix)) {
    throw new Error("Unsupported JSON Schema $ref: " + ref);
  }
  const key = ref.slice(prefix.length);
  const target = defs[key];
  if (!target) {
    throw new Error("Missing $defs target: " + key);
  }
  return target;
}

export function validateAgainstSchema(
  value: unknown,
  schema: JsonSchemaNode,
  defs: Readonly<Record<string, JsonSchemaNode>>,
  path = "$",
): string[] {
  const errors: string[] = [];

  if (schema.$ref !== undefined) {
    const target = resolveRef(schema.$ref, defs);
    errors.push(...validateAgainstSchema(value, target, defs, path));
    return errors;
  }

  if (schema.oneOf !== undefined) {
    let matches = 0;
    const branchErrs: string[][] = [];
    for (const branch of schema.oneOf) {
      const e = validateAgainstSchema(value, branch, defs, path);
      if (e.length === 0) matches++;
      else branchErrs.push(e);
    }
    if (matches !== 1) {
      errors.push(
        path +
          ": expected exactly 1 oneOf match, got " +
          matches +
          (matches === 0 && branchErrs[0] ? " (" + branchErrs[0][0] + ")" : ""),
      );
    }
  }

  if (schema.const !== undefined && !deepEqual(value, schema.const)) {
    errors.push(
      path +
        ": expected const " +
        JSON.stringify(schema.const) +
        ", got " +
        JSON.stringify(value),
    );
  }

  if (
    schema.enum !== undefined &&
    !schema.enum.some((entry) => deepEqual(entry, value))
  ) {
    errors.push(
      path +
        ": value " +
        JSON.stringify(value) +
        " not in enum " +
        JSON.stringify(schema.enum),
    );
  }

  if (schema.type !== undefined) {
    const actualType =
      value === null
        ? "null"
        : Array.isArray(value)
          ? "array"
          : typeof value;
    if (schema.type === "integer") {
      if (typeof value !== "number" || !Number.isInteger(value)) {
        errors.push(path + ": expected integer, got " + actualType);
        return errors;
      }
    } else if (actualType !== schema.type) {
      errors.push(path + ": expected " + schema.type + ", got " + actualType);
      return errors;
    }
  }

  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      errors.push(
        path + ": string length " + value.length + " < minLength " + schema.minLength,
      );
    }
    if (schema.pattern !== undefined) {
      const re = new RegExp(schema.pattern);
      if (!re.test(value)) {
        errors.push(path + ': string "' + value + '" failed pattern ' + schema.pattern);
      }
    }
  }

  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(path + ": number " + value + " < minimum " + schema.minimum);
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push(
        path + ": array length " + value.length + " < minItems " + schema.minItems,
      );
    }
    if (schema.uniqueItems) {
      for (let i = 0; i < value.length; i++) {
        for (let j = i + 1; j < value.length; j++) {
          if (deepEqual(value[i], value[j])) {
            errors.push(path + ": duplicate array items at [" + i + "] and [" + j + "]");
            break;
          }
        }
      }
    }
    if (schema.items !== undefined) {
      for (let i = 0; i < value.length; i++) {
        errors.push(
          ...validateAgainstSchema(value[i], schema.items, defs, path + "[" + i + "]"),
        );
      }
    }
  }

  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj);
    if (
      schema.minProperties !== undefined &&
      keys.length < schema.minProperties
    ) {
      errors.push(
        path +
          ": object key count " +
          keys.length +
          " < minProperties " +
          schema.minProperties,
      );
    }
    if (schema.required !== undefined) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(obj, reqKey)) {
          errors.push(path + ': missing required property "' + reqKey + '"');
        }
      }
    }
    const props = schema.properties ?? {};
    for (const [k, v] of Object.entries(obj)) {
      if (Object.prototype.hasOwnProperty.call(props, k)) {
        errors.push(
          ...validateAgainstSchema(v, props[k]!, defs, path + "." + k),
        );
      } else if (schema.additionalProperties === false) {
        errors.push(path + ': unexpected additional property "' + k + '"');
      } else if (
        schema.additionalProperties !== undefined &&
        typeof schema.additionalProperties === "object"
      ) {
        errors.push(
          ...validateAgainstSchema(
            v,
            schema.additionalProperties,
            defs,
            path + "." + k,
          ),
        );
      }
    }
  }

  return errors;
}

function omitKeys(
  obj: Record<string, unknown>,
  keys: readonly string[],
): Record<string, unknown> {
  const drop = new Set(keys);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (!drop.has(k)) out[k] = v;
  }
  return out;
}

export interface ManifestCatalogValidationSummary {
  readonly catalogVersion: string;
  readonly totalToolsInCatalog: number;
  readonly validatedManifestCount: number;
  readonly failedManifestCount: number;
  readonly byKind: Readonly<Record<string, { readonly validated: number; readonly failed: number; readonly toolName: string }>>;
  readonly auxiliaryToolChecks: readonly {
    readonly toolName: string;
    readonly passed: boolean;
    readonly errorCount: number;
  }[];
  readonly failures: readonly {
    readonly index: number;
    readonly kind: string;
    readonly toolName: string;
    readonly errors: readonly string[];
  }[];
  readonly catalogErgonomicsNotes: readonly string[];
}

export function validateArtifactsAgainstToolsCatalog(opts: {
  readonly catalog: BedstoneToolsCatalog;
  readonly artifacts: readonly SignedArtifact[];
  readonly sampleTreeBefore: Record<string, unknown>;
  readonly sampleTreeAfter: Record<string, unknown>;
  readonly sampleBundleNdjson: string;
}): ManifestCatalogValidationSummary {
  const toolsByName = new Map(opts.catalog.tools.map((t) => [t.name, t.inputSchema]));
  const defs = opts.catalog.$defs;
  const mustTool = (name: string): JsonSchemaNode => {
    const schema = toolsByName.get(name);
    if (!schema) throw new Error("Missing tool in tools.json: " + name);
    return schema;
  };

  const byKindMutable: Record<string, { validated: number; failed: number; toolName: string }> = {};
  const failures: {
    index: number;
    kind: string;
    toolName: string;
    errors: string[];
  }[] = [];

  for (let i = 0; i < opts.artifacts.length; i++) {
    const artifact = opts.artifacts[i]!;
    const raw = artifact as unknown as Record<string, unknown>;
    let toolName: string;
    let errors: string[] = [];

    const kindToDefAndTool: Record<
      SignedArtifact["kind"],
      { readonly defName: string; readonly tool: string }
    > = {
      inception: { defName: "InceptionManifest", tool: "bedstone_init_repository" },
      policy: { defName: "PolicyManifest", tool: "bedstone_update_policy" },
      commit: { defName: "CommitManifest", tool: "bedstone_commit" },
      stage: { defName: "StageManifest", tool: "bedstone_stage_proposal" },
      promote: { defName: "PromoteManifest", tool: "bedstone_promote_stage" },
      ticket_delta: {
        defName: "TicketDeltaManifest",
        tool: "bedstone_append_ticket_delta",
      },
      note: { defName: "NoteManifest", tool: "bedstone_append_note" },
      alert: { defName: "AlertManifest", tool: "bedstone_append_alert" },
      approval: { defName: "ApprovalManifest", tool: "bedstone_append_approval" },
    };

    const mapping = kindToDefAndTool[artifact.kind];
    toolName = `${mapping.tool} + $defs.${mapping.defName} + $defs.SignedArtifact`;
    errors.push(
      ...validateAgainstSchema(artifact, defs[mapping.defName]!, defs, "$"),
    );
    errors.push(
      ...validateAgainstSchema(artifact, defs["SignedArtifact"]!, defs, "$.signedArtifact"),
    );
    // Validate both signed and unsigned tool inputs against the unified tool schema
    errors.push(
      ...validateAgainstSchema(
        omitKeys(raw, ["format", "kind"]),
        mustTool(mapping.tool),
        defs,
        "$.toolInputSigned",
      ),
    );
    errors.push(
      ...validateAgainstSchema(
        omitKeys(raw, ["format", "kind", "signatures"]),
        mustTool(mapping.tool),
        defs,
        "$.toolInputUnsigned",
      ),
    );

    const bucket = byKindMutable[artifact.kind] ?? {
      validated: 0,
      failed: 0,
      toolName,
    };
    bucket.validated++;
    if (errors.length > 0) {
      bucket.failed++;
      failures.push({ index: i, kind: artifact.kind, toolName, errors });
    }
    byKindMutable[artifact.kind] = bucket;
  }

  // Also validate representative calls against the remaining 5 tools in tools.json
  const auxSamples: readonly { toolName: string; payload: unknown }[] = [
    {
      toolName: "bedstone_verify_repository",
      payload: {
        artifacts: opts.artifacts.slice(0, 3),
        mode: "offline",
        verifyBlobs: true,
      },
    },
    {
      toolName: "bedstone_verify_artifact",
      payload: {
        artifact: opts.artifacts[0],
        mode: "live",
        requireActivePolicyHead: true,
        verifyBlobs: true,
      },
    },
    {
      toolName: "bedstone_diff_trees",
      payload: {
        before: opts.sampleTreeBefore,
        after: opts.sampleTreeAfter,
      },
    },
    {
      toolName: "bedstone_encode_bundle",
      payload: {
        artifacts: opts.artifacts.slice(0, 3),
      },
    },
    {
      toolName: "bedstone_decode_bundle",
      payload: {
        ndjson: opts.sampleBundleNdjson,
      },
    },
  ];

  const auxiliaryToolChecks = auxSamples.map((sample) => {
    const errs = validateAgainstSchema(
      sample.payload,
      mustTool(sample.toolName),
      defs,
      "$",
    );
    return {
      toolName: sample.toolName,
      passed: errs.length === 0,
      errorCount: errs.length,
    };
  });

  const catalogErgonomicsNotes: string[] = [];
  if (!toolsByName.has("bedstone_commit")) {
    catalogErgonomicsNotes.push(
      "tools.json has no bedstone_commit tool inputSchema (commits must be validated via bedstone_verify_artifact + $defs primitives).",
    );
  }
  if (!defs["SignedArtifact"]) {
    catalogErgonomicsNotes.push(
      "tools.json defines $defs.InceptionManifest for full signed manifests, but lacks $defs.*Manifest / $defs.SignedArtifact schemas for policy/commit/stage/promote/ticket_delta/note/alert/approval.",
    );
  }
  // Check consistent optional signatures support across all 9 artifact creation tools
  for (const creationTool of [
    "bedstone_init_repository",
    "bedstone_update_policy",
    "bedstone_commit",
    "bedstone_stage_proposal",
    "bedstone_promote_stage",
    "bedstone_append_ticket_delta",
    "bedstone_append_note",
    "bedstone_append_alert",
    "bedstone_append_approval",
  ]) {
    const schema = toolsByName.get(creationTool);
    if (!schema?.properties?.["signatures"]) {
      catalogErgonomicsNotes.push(
        `Tool ${creationTool} inputSchema is missing optional signatures property.`,
      );
    }
  }

  return {
    catalogVersion: opts.catalog.version,
    totalToolsInCatalog: opts.catalog.tools.length,
    validatedManifestCount: opts.artifacts.length,
    failedManifestCount: failures.length,
    byKind: byKindMutable,
    auxiliaryToolChecks,
    failures,
    catalogErgonomicsNotes,
  };
}
