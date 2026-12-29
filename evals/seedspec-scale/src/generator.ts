import { createRng, synthesizeCsvFixture, synthesizeJsonFixture, synthesizeMarkdownBody, synthesizeProseParagraph, type SeededRng } from "./prng.ts";

export type TierId = "s" | "m" | "l" | "xl";

export interface TierSpec {
  readonly id: TierId;
  readonly label: string;
  readonly packageId: string;
  readonly packageName: string;
  readonly kind: "component" | "application" | "solution";
  readonly bundledPackageCount: number;
  readonly targetInlineMdBytes: number;
  readonly r2AssetEveryNPackages: number;
  readonly r2AssetsPerSelectedPackage: number;
  readonly r2AssetMinBytes: number;
  readonly r2AssetMaxBytes: number;
  readonly includeRootR2Fixtures: number;
  readonly extraModulesPerChild: number;
  readonly childSubDepth: boolean;
}

export const TIER_SPECS: Readonly<Record<TierId, TierSpec>> = {
  s: {
    id: "s",
    label: "Tier S — Small Component SeedSpec",
    packageId: "org.seedspec.eval.approval-card",
    packageName: "Approval Card Component",
    kind: "component",
    bundledPackageCount: 0,
    targetInlineMdBytes: 6800,
    r2AssetEveryNPackages: 0,
    r2AssetsPerSelectedPackage: 0,
    r2AssetMinBytes: 0,
    r2AssetMaxBytes: 0,
    includeRootR2Fixtures: 0,
    extraModulesPerChild: 0,
    childSubDepth: false,
  },
  m: {
    id: "m",
    label: "Tier M — Medium Module / Template SeedSpec",
    packageId: "org.seedspec.eval.crm-billing-workspace",
    packageName: "CRM & Billing Workspace Template",
    kind: "application",
    bundledPackageCount: 6,
    targetInlineMdBytes: 6400,
    r2AssetEveryNPackages: 1,
    r2AssetsPerSelectedPackage: 2,
    r2AssetMinBytes: 98_000,
    r2AssetMaxBytes: 148_000,
    includeRootR2Fixtures: 2,
    extraModulesPerChild: 2,
    childSubDepth: false,
  },
  l: {
    id: "l",
    label: "Tier L — Large App SeedSpec",
    packageId: "org.seedspec.eval.media-ops-platform",
    packageName: "Operations & Media Production Platform",
    kind: "solution",
    bundledPackageCount: 22,
    targetInlineMdBytes: 7200,
    r2AssetEveryNPackages: 1,
    r2AssetsPerSelectedPackage: 2,
    r2AssetMinBytes: 125_000,
    r2AssetMaxBytes: 210_000,
    includeRootR2Fixtures: 8,
    extraModulesPerChild: 6,
    childSubDepth: true,
  },
  xl: {
    id: "xl",
    label: "Tier XL — Big Multi-App Platform SeedSpec",
    packageId: "org.seedspec.eval.enterprise-multi-app-suite",
    packageName: "Enterprise Multi-App Platform SeedSpec",
    kind: "solution",
    bundledPackageCount: 60,
    targetInlineMdBytes: 7600,
    r2AssetEveryNPackages: 1,
    r2AssetsPerSelectedPackage: 2,
    r2AssetMinBytes: 165_000,
    r2AssetMaxBytes: 270_000,
    includeRootR2Fixtures: 18,
    extraModulesPerChild: 11,
    childSubDepth: true,
  },
};

export interface GeneratedSeedSpecRepo {
  readonly tier: TierSpec;
  readonly seed: number;
  readonly files: Map<string, Uint8Array>;
  readonly mutableSpecPaths: readonly string[];
  readonly mutablePolicyOrEvalPaths: readonly string[];
  readonly mutableR2Paths: readonly string[];
  readonly stats: {
    readonly fileCount: number;
    readonly totalBytes: number;
    readonly inlineCount: number;
    readonly inlineBytes: number;
    readonly r2Count: number;
    readonly r2Bytes: number;
    readonly bundledPackageCount: number;
    readonly markdownFileCount: number;
  };
}

const INLINE_MAX = 65_536;
const ENCODER = new TextEncoder();

const DOMAINS = [
  "commerce",
  "billing",
  "media-pipeline",
  "crm-workspace",
  "ops-control",
  "identity-governance",
] as const;

const MODULE_ARCHETYPES = [
  { id: "decisions", type: "intent", file: "INTENT.md", format: "dev.seedspec.intent", ver: "0.2" },
  { id: "workspace-rules", type: "policy", file: "POLICY.md", format: "dev.seedspec.policy", ver: "0.3" },
  { id: "delivery-skill", type: "skill", file: "SKILL.md", format: "dev.seedspec.skill", ver: "1" },
  { id: "contract-behavior", type: "behavior", file: "BEHAVIOR.md", format: "dev.seedspec.behavior", ver: "0.3" },
  { id: "acceptance-eval", type: "evaluation", file: "EVAL.md", format: "dev.seedspec.evaluation", ver: "0.2" },
  { id: "domain-reference", type: "reference", file: "NOTES.md", format: "dev.seedspec.reference", ver: "0.2" },
  { id: "cloudflare-profile", type: "implementation-profile", file: "PROFILE.md", format: "dev.seedspec.implementation-profile", ver: "0.2" },
  { id: "brand-design", type: "design", file: "DESIGN.md", format: "dev.seedspec.design", ver: "0.1" },
] as const;

function putText(files: Map<string, Uint8Array>, path: string, content: string): void {
  files.set(path, ENCODER.encode(content));
}

function buildDtcgTokens(rng: SeededRng, mode: "light" | "dark", pkgSlug: string): string {
  const isLight = mode === "light";
  const ink = isLight ? "#1a1c1e" : "#f3f4f6";
  const paper = isLight ? "#ffffff" : "#111827";
  const accent = rng.pick(["#2563eb", "#b8422e", "#0f766e", "#7c3aed", "#c2410c"]);
  return JSON.stringify(
    {
      $schema: "https://tr.designtokens.org/format/2025.10/",
      color: {
        $type: "color",
        ink: {
          $value: { colorSpace: "srgb", components: isLight ? [0.102, 0.11, 0.118] : [0.953, 0.957, 0.965], hex: ink },
          $description: "Primary foreground text for " + pkgSlug,
          $extensions: { "dev.seedspec.binding": [{ part: "surface-text", css: "color" }] },
        },
        paper: {
          $value: { colorSpace: "srgb", components: isLight ? [1, 1, 1] : [0.067, 0.094, 0.153], hex: paper },
          $description: "Primary background surface for " + pkgSlug,
          $extensions: { "dev.seedspec.binding": [{ part: "surface", css: "background-color" }] },
        },
        accent: {
          $value: { colorSpace: "srgb", components: [0.15, 0.39, 0.92], hex: accent },
          $description: "Interactive accent for " + pkgSlug,
          $extensions: { "dev.seedspec.binding": [{ part: "badge", css: "background-color" }] },
        },
      },
      space: {
        $type: "dimension",
        "card-padding": { $value: { value: rng.int(8, 20), unit: "px" }, $description: "Inner padding" },
        "section-gap": { $value: { value: rng.int(12, 32), unit: "px" }, $description: "Vertical spacing" },
      },
    },
    null,
    2,
  ) + "\n";
}

function buildBehaviorSchemaJson(pkgSlug: string): string {
  return JSON.stringify(
    {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      $id: "https://seedspec.dev/schemas/" + pkgSlug + "/checklist.schema.json",
      title: "SeedSpec Custom Checklist Format for " + pkgSlug,
      type: "object",
      required: ["name", "format", "items"],
      properties: {
        name: { type: "string", minLength: 1 },
        format: { type: "string", pattern: "^[a-z0-9.-]+/[0-9]+\\.[0-9]+$" },
        items: {
          type: "array",
          minItems: 1,
          items: {
            type: "object",
            required: ["id", "strength", "check"],
            properties: {
              id: { type: "string" },
              strength: { enum: ["must", "should", "may"] },
              check: { type: "string" },
            },
            additionalProperties: false,
          },
        },
      },
      additionalProperties: false,
    },
    null,
    2,
  ) + "\n";
}

function buildContextModuleDoc(
  rng: SeededRng,
  arch: { readonly id: string; readonly type: string; readonly file: string; readonly format: string; readonly ver: string },
  pkgSlug: string,
  domain: string,
  targetBytes: number,
): string {
  const fmLines = [
    "---",
    "name: " + arch.id + "-" + pkgSlug,
    "description: " + arch.type + " context module governing " + domain + " in " + pkgSlug + ".",
    "format: " + arch.format + "/" + arch.ver,
  ];
  if (arch.type === "behavior") {
    fmLines.push("strength: must");
    fmLines.push('applies-when: "Any staged change modifies ' + domain + ' state or outputs."');
  } else if (arch.type === "policy") {
    fmLines.push("rules:");
    fmLines.push("  - id: offline-verification");
    fmLines.push("    strength: must");
    fmLines.push("    rule: Never rely on ambient network calls during SeedSpec validation.");
    fmLines.push("    enforce: { network: deny }");
    fmLines.push("  - id: parent-policy-authority");
    fmLines.push("    strength: must");
    fmLines.push("    rule: Require distinct promoter quorum for main ref promotion.");
  } else if (arch.type === "evaluation") {
    fmLines.push("checks:");
    fmLines.push("  - id: contract-check");
    fmLines.push("    criterion: deterministic-output");
    fmLines.push("    kind: command");
    fmLines.push("    description: Verify deterministic output against hidden fixtures.");
    fmLines.push('    run: { argv: ["node", "checks/verify.mjs", "' + pkgSlug + '"], timeout_seconds: 30 }');
  } else if (arch.type === "design") {
    fmLines.push("modes: [light, dark]");
    fmLines.push("source: tokens/");
  }
  fmLines.push("---");

  const body = synthesizeMarkdownBody(
    rng,
    arch.id + " (" + pkgSlug + ")",
    domain + " " + arch.type,
    ["deterministic-output", "bounded-latency", "strict-provenance"],
    targetBytes,
    [domain, arch.type, pkgSlug, "bedstone-unpacked"],
  );
  return fmLines.join("\n") + "\n" + body;
}

function buildSpecMd(
  rng: SeededRng,
  opts: {
    readonly id: string;
    readonly name: string;
    readonly kind: string;
    readonly version: string;
    readonly domain: string;
    readonly targetBytes: number;
    readonly contextModules: readonly { id: string; type: string; path: string; format: string; ver: string }[];
    readonly bundledChildren: readonly { id: string; path: string }[];
    readonly sentinelToken?: string;
  },
): string {
  const cmYaml = opts.contextModules
    .map(
      (m) =>
        "  - { id: " +
        m.id +
        ", type: " +
        m.type +
        ', description: "' +
        m.type +
        " module for " +
        opts.domain +
        '", path: ' +
        m.path +
        ", format: { id: " +
        m.format +
        ', version: "' +
        m.ver +
        '" } }',
    )
    .join("\n");

  const childYaml =
    opts.bundledChildren.length > 0
      ? "bundled_packages:\n" +
        opts.bundledChildren
          .map((c) => "  - { id: " + c.id + ", path: " + c.path + " }")
          .join("\n") +
        "\n"
      : "";

  const frontmatter = [
    "---",
    "id: " + opts.id,
    "name: " + opts.name,
    "kind: " + opts.kind,
    'version: "' + opts.version + '"',
    'target_protocol: "0.6"',
    "description: Grounded SeedSpec 0.6 package for " + opts.name + " (" + opts.domain + ").",
    "metadata:",
    "  license: MIT",
    "  repository: https://github.com/intentionalitysoftware/bedstone",
    "configuration:",
    "  sections:",
    "    - id: workspace-defaults",
    "      path: configuration/defaults.yaml",
    "prerequisites:",
    "  sections:",
    "    - id: runtime-prereqs",
    "      path: prerequisites/runtime.yaml",
    "success:",
    "  sections:",
    "    - id: acceptance-criteria",
    "      path: success/criteria.yaml",
    "tasks:",
    "  sections:",
    "    - id: implementation-steps",
    "      path: tasks/implementation.yaml",
    "capabilities:",
    "  sections:",
    "    - id: observable-capabilities",
    "      path: capabilities/core.yaml",
    "context_modules:",
    cmYaml,
    childYaml.trimEnd(),
    "---",
  ]
    .filter((line) => line.length > 0)
    .join("\n");

  const extraKeywords = [
    opts.domain,
    opts.id,
    "loudness normalization",
    "deviceBoundOnly",
    ...(opts.sentinelToken ? [opts.sentinelToken] : []),
  ];
  const body = synthesizeMarkdownBody(
    rng,
    opts.name,
    opts.domain,
    ["deterministic-output", "quorum-verified", "offline-replay", "bounded-latency"],
    opts.targetBytes,
    extraKeywords,
  );
  return frontmatter + "\n" + body;
}

function populatePackageDirectory(
  rng: SeededRng,
  files: Map<string, Uint8Array>,
  opts: {
    readonly prefix: string;
    readonly pkgId: string;
    readonly pkgSlug: string;
    readonly pkgName: string;
    readonly kind: string;
    readonly domain: string;
    readonly mdTargetBytes: number;
    readonly moduleCount: number;
    readonly extraModules: number;
    readonly bundledChildren: readonly { id: string; path: string }[];
    readonly r2FixtureCount: number;
    readonly r2MinBytes: number;
    readonly r2MaxBytes: number;
    readonly sentinelToken?: string;
    readonly mutableSpecPaths: string[];
    readonly mutablePolicyOrEvalPaths: string[];
    readonly mutableR2Paths: string[];
  },
): void {
  const p = (rel: string) => (opts.prefix.length > 0 ? opts.prefix + "/" + rel : rel);

  putText(
    files,
    p("seedspec.yaml"),
    [
      "id: " + opts.pkgId,
      "name: " + opts.pkgName,
      "kind: " + opts.kind,
      'version: "1.0.0"',
      'target_protocol: "0.6"',
      "metadata:",
      "  license: MIT",
      "",
    ].join("\n"),
  );

  putText(
    files,
    p("README.md"),
    "# " + opts.pkgName + "\n\n" + synthesizeProseParagraph(rng, opts.domain, 4) + "\n",
  );

  putText(
    files,
    p("configuration/defaults.yaml"),
    [
      "variables:",
      "  - id: budget-limit-cents",
      "    name: Budget limit",
      "    type: integer",
      "    required: true",
      "    default: " + String(rng.int(1000, 50000)),
      "  - id: strict-provenance",
      "    name: Strict provenance enforcement",
      "    type: boolean",
      "    required: true",
      "    default: true",
      "  - id: deployment-region",
      "    name: Target Cloudflare region hint",
      "    type: string",
      "    required: false",
      '    default: "' + rng.pick(["wnam", "enam", "weur", "apac"]) + '"',
      "",
    ].join("\n"),
  );

  putText(
    files,
    p("prerequisites/runtime.yaml"),
    [
      "items:",
      "  - id: webcrypto-runtime",
      "    name: Standard WebCrypto runtime (Node 24+, Bun, Cloudflare Workers)",
      "    kind: runtime",
      "    required: true",
      "  - id: r2-spillover-bucket",
      "    name: Content-addressed R2 blob bucket for > 64 KiB assets",
      "    kind: storage",
      "    required: false",
      "",
    ].join("\n"),
  );

  putText(
    files,
    p("success/criteria.yaml"),
    [
      "criteria:",
      "  - id: deterministic-output",
      "    description: Canonical JCS and SHA-256 digests match byte-for-byte across Node 24, Bun, and workerd.",
      "  - id: quorum-verified",
      "    description: Every promotion to main requires verified promoter quorum distinct from stage author.",
      "  - id: offline-replay",
      "    description: Exported NDJSON bundle verifies completely offline from inception without host trust.",
      "  - id: bounded-latency",
      "    description: Full-text search and projection queries stay within interactive p95 latency targets.",
      "",
    ].join("\n"),
  );

  putText(
    files,
    p("tasks/implementation.yaml"),
    [
      "items:",
      "  - id: author-contract",
      "    instruction: Author canonical SPEC.md frontmatter and criteria anchors for " + opts.pkgSlug + ".",
      "    capabilities: [core-execution]",
      "    success_criteria: [deterministic-output]",
      "  - id: verify-governance",
      "    instruction: Stage changes with ephemeral Ed25519 key and verify promoter WebAuthn quorum.",
      "    capabilities: [governance-audit]",
      "    success_criteria: [quorum-verified, offline-replay]",
      "",
    ].join("\n"),
  );

  putText(
    files,
    p("capabilities/core.yaml"),
    [
      "items:",
      "  - id: core-execution",
      "    name: Deterministic " + opts.domain + " execution",
      "    description: Executes " + opts.pkgSlug + " under deterministic configuration and receipts.",
      "    success_criteria: [deterministic-output, bounded-latency]",
      "  - id: governance-audit",
      "    name: Signed DAG governance audit",
      "    description: Verifies parent policy authority and offline bundle replay.",
      "    success_criteria: [quorum-verified, offline-replay]",
      "",
    ].join("\n"),
  );

  putText(files, p("formats/checklist.schema.json"), buildBehaviorSchemaJson(opts.pkgSlug));

  const cmEntries: { id: string; type: string; path: string; format: string; ver: string }[] = [];
  const baseModules = MODULE_ARCHETYPES.slice(0, Math.min(opts.moduleCount, MODULE_ARCHETYPES.length));

  for (const arch of baseModules) {
    const relPath = "context-modules/" + arch.id + "/" + arch.file;
    const fullPath = p(relPath);
    const mdBytes =
      arch.type === "evaluation" || arch.type === "policy"
        ? Math.max(1800, Math.floor(opts.mdTargetBytes * 0.45))
        : Math.max(1200, Math.floor(opts.mdTargetBytes * 0.35));
    putText(files, fullPath, buildContextModuleDoc(rng, arch, opts.pkgSlug, opts.domain, mdBytes));
    cmEntries.push({
      id: arch.id,
      type: arch.type,
      path: relPath,
      format: arch.format,
      ver: arch.ver,
    });

    if (arch.type === "policy" || arch.type === "evaluation") {
      opts.mutablePolicyOrEvalPaths.push(fullPath);
    }

    if (arch.type === "design") {
      putText(
        files,
        p("context-modules/" + arch.id + "/tokens/light.tokens.json"),
        buildDtcgTokens(rng, "light", opts.pkgSlug),
      );
      putText(
        files,
        p("context-modules/" + arch.id + "/tokens/dark.tokens.json"),
        buildDtcgTokens(rng, "dark", opts.pkgSlug),
      );
    } else if (arch.type === "evaluation") {
      putText(
        files,
        p("context-modules/" + arch.id + "/fixtures/smoke-cases.json"),
        synthesizeJsonFixture(rng, opts.pkgSlug + "-smoke", opts.domain, rng.int(4500, 9500)),
      );
    } else if (arch.type === "skill") {
      putText(
        files,
        p("context-modules/" + arch.id + "/references/runbook.md"),
        synthesizeMarkdownBody(
          rng,
          "Operator Runbook — " + opts.pkgSlug,
          opts.domain + " runbook",
          ["bounded-latency"],
          rng.int(1800, 3400),
          [opts.domain, "runbook"],
        ),
      );
    }
  }

  for (let i = 0; i < opts.extraModules; i++) {
    const template = MODULE_ARCHETYPES[i % MODULE_ARCHETYPES.length]!;
    const modId = template.id + "-" + String(i + 1).padStart(2, "0");
    const relPath = "context-modules/" + modId + "/" + template.file;
    const fullPath = p(relPath);
    putText(
      files,
      fullPath,
      buildContextModuleDoc(
        rng,
        { ...template, id: modId },
        opts.pkgSlug,
        opts.domain,
        rng.int(2200, 5400),
      ),
    );
    cmEntries.push({
      id: modId,
      type: template.type,
      path: relPath,
      format: template.format,
      ver: template.ver,
    });
    if (i % 3 === 0) {
      putText(
        files,
        p("context-modules/" + modId + "/fixtures/cases.json"),
        synthesizeJsonFixture(rng, opts.pkgSlug + "-" + modId, opts.domain, rng.int(3500, 12000)),
      );
    } else if (i % 3 === 1) {
      putText(
        files,
        p("context-modules/" + modId + "/data/reference.csv"),
        synthesizeCsvFixture(rng, opts.pkgSlug + "_" + modId, rng.int(3000, 9500)),
      );
    }
  }

  for (let r = 0; r < opts.r2FixtureCount; r++) {
    const targetBytes = rng.int(opts.r2MinBytes, opts.r2MaxBytes);
    const isCsv = r % 2 === 1;
    const rel = isCsv
      ? "context-modules/acceptance-eval/fixtures/dataset-" + String(r + 1).padStart(2, "0") + ".csv"
      : "context-modules/acceptance-eval/fixtures/eval-suite-" + String(r + 1).padStart(2, "0") + ".json";
    const fullPath = p(rel);
    const content = isCsv
      ? synthesizeCsvFixture(rng, opts.pkgSlug + "_ds_" + String(r + 1), targetBytes)
      : synthesizeJsonFixture(rng, opts.pkgSlug + "-r2-" + String(r + 1), opts.domain, targetBytes);
    putText(files, fullPath, content);
    opts.mutableR2Paths.push(fullPath);
  }

  const specPath = p("SPEC.md");
  putText(
    files,
    specPath,
    buildSpecMd(rng, {
      id: opts.pkgId,
      name: opts.pkgName,
      kind: opts.kind,
      version: "1.0.0",
      domain: opts.domain,
      targetBytes: opts.mdTargetBytes,
      contextModules: cmEntries,
      bundledChildren: opts.bundledChildren,
      sentinelToken: opts.sentinelToken,
    }),
  );
  opts.mutableSpecPaths.push(specPath);
}

export function generateSeedSpecRepo(
  tierId: TierId,
  seed = 20261229,
): GeneratedSeedSpecRepo {
  const tier = TIER_SPECS[tierId];
  const rng = createRng(seed ^ (tierId.charCodeAt(0) * 2654435761));
  const files = new Map<string, Uint8Array>();
  const mutableSpecPaths: string[] = [];
  const mutablePolicyOrEvalPaths: string[] = [];
  const mutableR2Paths: string[] = [];

  const bundledChildren: { id: string; path: string }[] = [];

  for (let i = 0; i < tier.bundledPackageCount; i++) {
    const domain = DOMAINS[i % DOMAINS.length]!;
    const childSlug = domain + "-mod-" + String(i + 1).padStart(2, "0");
    const childId = tier.packageId + "." + childSlug;
    const childRelDir = "bundled-packages/" + childSlug;
    bundledChildren.push({ id: childId, path: childRelDir });

    const grandchildList: { id: string; path: string }[] = [];
    if (tier.childSubDepth && i % 4 === 0) {
      const grandSlug = childSlug + "-sub";
      const grandId = childId + ".sub";
      const grandRel = "bundled-packages/" + grandSlug;
      grandchildList.push({ id: grandId, path: grandRel });
      populatePackageDirectory(rng, files, {
        prefix: childRelDir + "/" + grandRel,
        pkgId: grandId,
        pkgSlug: grandSlug,
        pkgName: "Sub-Component " + grandSlug,
        kind: "component",
        domain,
        mdTargetBytes: Math.floor(tier.targetInlineMdBytes * 0.6),
        moduleCount: 4,
        extraModules: 0,
        bundledChildren: [],
        r2FixtureCount: 0,
        r2MinBytes: 0,
        r2MaxBytes: 0,
        mutableSpecPaths,
        mutablePolicyOrEvalPaths,
        mutableR2Paths,
      });
    }

    const r2CountForChild =
      tier.r2AssetEveryNPackages > 0 && i % tier.r2AssetEveryNPackages === 0
        ? tier.r2AssetsPerSelectedPackage
        : 0;

    populatePackageDirectory(rng, files, {
      prefix: childRelDir,
      pkgId: childId,
      pkgSlug: childSlug,
      pkgName: domain.toUpperCase() + " Module " + String(i + 1).padStart(2, "0"),
      kind: i % 3 === 0 ? "workflow" : "component",
      domain,
      mdTargetBytes: tier.targetInlineMdBytes,
      moduleCount: tierId === "m" ? 6 : 8,
      extraModules: tier.extraModulesPerChild,
      bundledChildren: grandchildList,
      r2FixtureCount: r2CountForChild,
      r2MinBytes: tier.r2AssetMinBytes,
      r2MaxBytes: tier.r2AssetMaxBytes,
      sentinelToken: i === 0 ? "bedstone_tier_" + tierId + "_primary_anchor" : undefined,
      mutableSpecPaths,
      mutablePolicyOrEvalPaths,
      mutableR2Paths,
    });
  }

  populatePackageDirectory(rng, files, {
    prefix: "",
    pkgId: tier.packageId,
    pkgSlug: "root-" + tierId,
    pkgName: tier.packageName,
    kind: tier.kind,
    domain: "platform-canon",
    mdTargetBytes: tierId === "s" ? 13500 : tier.targetInlineMdBytes + 4000,
    moduleCount: tierId === "s" ? 6 : 8,
    extraModules: tierId === "s" ? 0 : 2,
    bundledChildren,
    r2FixtureCount: tier.includeRootR2Fixtures,
    r2MinBytes: tier.r2AssetMinBytes,
    r2MaxBytes: tier.r2AssetMaxBytes,
    sentinelToken: "seedspec_root_anchor_" + tierId,
    mutableSpecPaths,
    mutablePolicyOrEvalPaths,
    mutableR2Paths,
  });

  let totalBytes = 0;
  let inlineCount = 0;
  let inlineBytes = 0;
  let r2Count = 0;
  let r2Bytes = 0;
  let markdownFileCount = 0;

  for (const [path, bytes] of files.entries()) {
    totalBytes += bytes.byteLength;
    if (bytes.byteLength <= INLINE_MAX) {
      inlineCount++;
      inlineBytes += bytes.byteLength;
    } else {
      r2Count++;
      r2Bytes += bytes.byteLength;
    }
    if (path.endsWith(".md")) {
      markdownFileCount++;
    }
  }

  return {
    tier,
    seed,
    files,
    mutableSpecPaths,
    mutablePolicyOrEvalPaths,
    mutableR2Paths,
    stats: {
      fileCount: files.size,
      totalBytes,
      inlineCount,
      inlineBytes,
      r2Count,
      r2Bytes,
      bundledPackageCount: tier.bundledPackageCount,
      markdownFileCount,
    },
  };
}

export interface StepMutation {
  readonly changedFiles: ReadonlyMap<string, Uint8Array>;
  readonly competingFiles: ReadonlyMap<string, Uint8Array>;
  readonly sentinelToken: string;
  readonly summary: string;
}

export function buildStepMutation(
  repo: GeneratedSeedSpecRepo,
  currentFiles: ReadonlyMap<string, Uint8Array>,
  step: number,
  seed: number,
): StepMutation {
  const rng = createRng(seed + step * 7919);
  const decoder = new TextDecoder("utf-8");
  const sentinelToken = "bedstone_step_" + repo.tier.id + "_v" + String(step).padStart(2, "0");

  const changedFiles = new Map<string, Uint8Array>();

  const specPath = repo.mutableSpecPaths[step % repo.mutableSpecPaths.length]!;
  const existingSpec = decoder.decode(currentFiles.get(specPath)!);
  const specAddendum =
    "\n### Revision v1.0." +
    String(step) +
    " (" +
    sentinelToken +
    ")\n\n" +
    synthesizeProseParagraph(rng, "revision-" + String(step), 2) +
    "\n";
  changedFiles.set(specPath, ENCODER.encode(existingSpec + specAddendum));

  if (repo.mutablePolicyOrEvalPaths.length > 0) {
    const modPath =
      repo.mutablePolicyOrEvalPaths[step % repo.mutablePolicyOrEvalPaths.length]!;
    const existingMod = decoder.decode(currentFiles.get(modPath)!);
    const modAddendum =
      "\n- **Step " +
      String(step) +
      " check (" +
      sentinelToken +
      "):** " +
      synthesizeProseParagraph(rng, "eval-step-" + String(step), 1) +
      "\n";
    changedFiles.set(modPath, ENCODER.encode(existingMod + modAddendum));
  }

  if (step % 4 === 0 && repo.mutableR2Paths.length > 0) {
    const r2Path = repo.mutableR2Paths[(step / 4 - 1) % repo.mutableR2Paths.length]!;
    const existingR2 = currentFiles.get(r2Path)!;
    const isCsv = r2Path.endsWith(".csv");
    const newR2 = isCsv
      ? synthesizeCsvFixture(rng, "rev_" + String(step), existingR2.byteLength)
      : synthesizeJsonFixture(rng, "rev-" + String(step), sentinelToken, existingR2.byteLength);
    changedFiles.set(r2Path, ENCODER.encode(newR2));
  }

  const competingFiles = new Map<string, Uint8Array>();
  const competingAddendum =
    "\n### Competing Proposal v1.0." +
    String(step) +
    "-alt (superseded_candidate_" +
    rng.hex(8) +
    ")\n\n" +
    synthesizeProseParagraph(rng, "competing-" + String(step), 2) +
    "\n";
  competingFiles.set(specPath, ENCODER.encode(existingSpec + competingAddendum));
  if (step % 8 === 0 && repo.mutableR2Paths.length > 0) {
    const compR2Path = repo.mutableR2Paths[0]!;
    competingFiles.set(
      compR2Path,
      ENCODER.encode(synthesizeJsonFixture(rng, "competing-r2-" + String(step), "superseded", 72_000)),
    );
  }

  return {
    changedFiles,
    competingFiles,
    sentinelToken,
    summary:
      "SeedSpec v1.0." +
      String(step) +
      ": update " +
      String(changedFiles.size) +
      " file(s) (" +
      Array.from(changedFiles.keys()).join(", ") +
      ")",
  };
}
