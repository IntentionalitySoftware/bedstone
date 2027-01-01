export interface NavItem {
  readonly label: string;
  readonly href: string;
  readonly external?: boolean;
  readonly matchPrefixes?: readonly string[];
}

export const SITE_URL = "https://bedstone.dev";
export const GITHUB_URL = "https://github.com/IntentionalitySoftware/bedstone";

export const SPEC_URL = GITHUB_URL + "/blob/main/specs/v0.3.md";

export const DOCS_REFERENCE_PATHS: readonly string[] = [
  "/cli/",
  "/core/",
  "/architecture/",
  "/protocol/",
  "/schemas/",
  "/security/",
  "/conformance/",
  "/compare/",
];

export const TOP_NAV: readonly NavItem[] = [
  { label: "Overview", href: "/" },
  { label: "Quickstart", href: "/quickstart/" },
  { label: "Examples", href: "/examples/" },
  { label: "Deploy", href: "/deploy/", matchPrefixes: ["/deploy/rivet/"] },
  { label: "Docs", href: "/cli/", matchPrefixes: DOCS_REFERENCE_PATHS },
];

export function isTopNavActive(item: NavItem, canonicalPath: string): boolean {
  if (canonicalPath === item.href) return true;
  if (item.matchPrefixes) {
    return item.matchPrefixes.includes(canonicalPath);
  }
  return false;
}

export const DOCS_SIDEBAR_GROUPS: readonly {
  readonly title: string;
  readonly items: readonly NavItem[];
}[] = [
  {
    title: "Getting Started",
    items: [
      { label: "Quickstart", href: "/quickstart/" },
      { label: "Examples", href: "/examples/" },
      { label: "Self-hosting on Cloudflare", href: "/deploy/" },
      { label: "Self-hosting on Rivet", href: "/deploy/rivet/" },
    ],
  },
  {
    title: "Reference",
    items: [
      { label: "CLI reference", href: "/cli/" },
      { label: "Core library", href: "/core/" },
      { label: "Storage & HTTP API", href: "/architecture/" },
      { label: "Protocol & verification", href: "/protocol/" },
      { label: "Schemas & tool catalog", href: "/schemas/" },
    ],
  },
  {
    title: "Assurance",
    items: [
      { label: "Security & threat model", href: "/security/" },
      { label: "Conformance & testing", href: "/conformance/" },
      { label: "Comparisons", href: "/compare/" },
    ],
  },
  {
    title: "Resources",
    items: [
      { label: "GitHub repository", href: GITHUB_URL, external: true },
      { label: "Protocol specification", href: SPEC_URL, external: true },
      { label: "SECURITY.md", href: GITHUB_URL + "/blob/main/SECURITY.md", external: true },
      { label: "tools-v0.3.json", href: "/schemas/tools-v0.3.json" },
      { label: "llms.txt", href: "/llms.txt" },
    ],
  },
];

export const FOOTER_NAV: readonly NavItem[] = [
  { label: "Quickstart", href: "/quickstart/" },
  { label: "Examples", href: "/examples/" },
  { label: "Deploy", href: "/deploy/" },
  { label: "Rivet", href: "/deploy/rivet/" },
  { label: "CLI", href: "/cli/" },
  { label: "Core", href: "/core/" },
  { label: "HTTP API", href: "/architecture/" },
  { label: "Protocol", href: "/protocol/" },
  { label: "Schemas", href: "/schemas/" },
  { label: "Security", href: "/security/" },
  { label: "Conformance", href: "/conformance/" },
  { label: "Compare", href: "/compare/" },
  { label: "GitHub", href: GITHUB_URL, external: true },
  { label: "llms.txt", href: "/llms.txt" },
];
