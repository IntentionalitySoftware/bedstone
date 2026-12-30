import toolsCatalogRaw from "../../public/schemas/tools-v0.json";

export interface ToolCatalogEntry {
  readonly name: string;
  readonly description: string;
  readonly requiredInputs: readonly string[];
  readonly optionalInputs: readonly string[];
}

interface RawTool {
  readonly name: string;
  readonly description: string;
  readonly inputSchema?: {
    readonly required?: readonly string[];
    readonly properties?: Readonly<Record<string, unknown>>;
  };
}

const raw = toolsCatalogRaw as {
  readonly $id: string;
  readonly $schema: string;
  readonly version: string;
  readonly title: string;
  readonly description: string;
  readonly $defs: Readonly<Record<string, { readonly enum?: readonly string[] }>>;
  readonly tools: readonly RawTool[];
};

export const CATALOG_META = {
  id: raw.$id,
  schema: raw.$schema,
  version: raw.version,
  title: raw.title,
  description: raw.description,
  defsCount: Object.keys(raw.$defs).length,
  toolsCount: raw.tools.length,
} as const;

export const TOOL_ENTRIES: readonly ToolCatalogEntry[] = raw.tools.map((tool) => {
  const required = tool.inputSchema?.required ?? [];
  const requiredSet = new Set(required);
  const allProps = Object.keys(tool.inputSchema?.properties ?? {});
  return {
    name: tool.name,
    description: tool.description,
    requiredInputs: required,
    optionalInputs: allProps.filter((k) => !requiredSet.has(k)),
  };
});

export const ERROR_CODES: readonly string[] =
  raw.$defs["BedstoneErrorCode"]?.enum ?? [];

export const ARTIFACT_KINDS: readonly string[] =
  raw.$defs["ArtifactKind"]?.enum ?? [];

export const ROLES: readonly string[] =
  raw.$defs["Role"]?.enum ?? [];
