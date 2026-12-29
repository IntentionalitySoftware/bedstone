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

    switch (artifact.kind) {
      case "inception": {
        toolName = "bedstone_init_repository + $defs.InceptionManifest";
        errors.push(
          ...validateAgainstSchema(artifact, defs["InceptionManifest"]!, defs, "$"),
        );
        errors.push(
          ...validateAgainstSchema(
            omitKeys(raw, ["format", "kind"]),
            mustTool("bedstone_init_repository"),
            defs,
            "$.toolInput",
          ),
        );
        break;
      }
      case "policy": {
        toolName = "bedstone_update_policy";
        errors.push(
          ...validateAgainstSchema(
            omitKeys(raw, ["format", "kind"]),
            mustTool("bedstone_update_policy"),
            defs,
            "$",
          ),
        );
        break;
      }
      case "stage": {
        toolName = "bedstone_stage_proposal + $defs.ArtifactSignature";
        errors.push(
          ...validateAgainstSchema(
            omitKeys(raw, ["format", "kind", "signatures"]),
            mustTool("bedstone_stage_proposal"),
            defs,
            "$",
          ),
        );
        for (let s = 0; s < artifact.signatures.length; s++) {
          errors.push(
            ...validateAgainstSchema(
              artifact.signatures[s],
              defs["ArtifactSignature"]!,
              defs,
              "$.signatures[" + s + "]",
            ),
          );
        }
        break;
      }
      case "promote": {
        toolName = "bedstone_promote_stage";
        errors.push(
          ...validateAgainstSchema(
            omitKeys(raw, ["format", "kind"]),
            mustTool("bedstone_promote_stage"),
            defs,
            "$",
          ),
        );
        break;
      }
      case "ticket_delta": {
        toolName = "bedstone_append_ticket_delta + $defs.ArtifactSignature";
        errors.push(
          ...validateAgainstSchema(
            omitKeys(raw, ["format", "kind", "signatures"]),
            mustTool("bedstone_append_ticket_delta"),
            defs,
            "$",
          ),
        );
        for (let s = 0; s < artifact.signatures.length; s++) {
          errors.push(
            ...validateAgainstSchema(
              artifact.signatures[s],
              defs["ArtifactSignature"]!,
              defs,
              "$.signatures[" + s + "]",
            ),
          );
        }
        break;
      }
      case "note": {
        toolName = "bedstone_append_note + $defs.ArtifactSignature";
        errors.push(
          ...validateAgainstSchema(
            omitKeys(raw, ["format", "kind", "signatures"]),
            mustTool("bedstone_append_note"),
            defs,
            "$",
          ),
        );
        for (let s = 0; s < artifact.signatures.length; s++) {
          errors.push(
            ...validateAgainstSchema(
              artifact.signatures[s],
              defs["ArtifactSignature"]!,
              defs,
              "$.signatures[" + s + "]",
            ),
          );
        }
        break;
      }
      case "alert": {
        toolName = "bedstone_append_alert + $defs.ArtifactSignature";
        errors.push(
          ...validateAgainstSchema(
            omitKeys(raw, ["format", "kind", "signatures"]),
            mustTool("bedstone_append_alert"),
            defs,
            "$",
          ),
        );
        for (let s = 0; s < artifact.signatures.length; s++) {
          errors.push(
            ...validateAgainstSchema(
              artifact.signatures[s],
              defs["ArtifactSignature"]!,
              defs,
              "$.signatures[" + s + "]",
            ),
          );
        }
        break;
      }
      case "approval": {
        toolName = "bedstone_append_approval + $defs.ArtifactSignature";
        errors.push(
          ...validateAgainstSchema(
            omitKeys(raw, ["format", "kind", "signatures"]),
            mustTool("bedstone_append_approval"),
            defs,
            "$",
          ),
        );
        for (let s = 0; s < artifact.signatures.length; s++) {
          errors.push(
            ...validateAgainstSchema(
              artifact.signatures[s],
              defs["ArtifactSignature"]!,
              defs,
              "$.signatures[" + s + "]",
            ),
          );
        }
        break;
      }
      case "commit": {
        toolName = "bedstone_verify_artifact + $defs.{BedstoneId,RefName,FileTree,Sha256Hex,ArtifactSignature}";
        errors.push(
          ...validateAgainstSchema(
            { artifact: raw, mode: "live", verifyBlobs: true },
            mustTool("bedstone_verify_artifact"),
            defs,
            "$",
          ),
        );
        errors.push(
          ...validateAgainstSchema(artifact.bedstone_id, defs["BedstoneId"]!, defs, "$.bedstone_id"),
        );
        errors.push(
          ...validateAgainstSchema(artifact.ref, defs["RefName"]!, defs, "$.ref"),
        );
        errors.push(
          ...validateAgainstSchema(artifact.tree, defs["FileTree"]!, defs, "$.tree"),
        );
        errors.push(
          ...validateAgainstSchema(artifact.tree_digest, defs["Sha256Hex"]!, defs, "$.tree_digest"),
        );
        for (let p = 0; p < artifact.parents.length; p++) {
          errors.push(
            ...validateAgainstSchema(artifact.parents[p], defs["Sha256Hex"]!, defs, "$.parents[" + p + "]"),
          );
        }
        for (let s = 0; s < artifact.signatures.length; s++) {
          errors.push(
            ...validateAgainstSchema(
              artifact.signatures[s],
              defs["ArtifactSignature"]!,
              defs,
              "$.signatures[" + s + "]",
            ),
          );
        }
        break;
      }
    }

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
  catalogErgonomicsNotes.push(
    "Tool inputSchemas differ on signatures: bedstone_update_policy & bedstone_promote_stage require signatures, bedstone_init_repository makes signatures optional, and stage/ticket_delta/note/alert/approval omit signatures entirely (requiring unsigned-tool-input vs signed-manifest separation).",
  );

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
