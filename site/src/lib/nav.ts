export interface NavItem {
  readonly label: string;
  readonly href: string;
  readonly external?: boolean;
  readonly matchPrefixes?: readonly string[];
}

export const SITE_URL = "https://bedstone.dev";
export const GITHUB_URL = "https://github.com/IntentionalitySoftware/bedstone";

export const DOCS_REFERENCE_PATHS: readonly string[] = [
  "/cli/",
  "/architecture/",
  "/protocol/",
  "/schemas/",
  "/security/",
  "/compare/",
];

export const TOP_NAV: readonly NavItem[] = [
  { label: "Overview", href: "/" },
  { label: "Quickstart", href: "/quickstart/" },
  { label: "Examples", href: "/examples/" },
  { label: "Deploy", href: "/deploy/" },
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
    ],
  },
  {
    title: "Reference",
    items: [
      { label: "CLI reference", href: "/cli/" },
      { label: "Storage & HTTP API", href: "/architecture/" },
      { label: "Protocol & verification", href: "/protocol/" },
      { label: "Schemas & tool catalog", href: "/schemas/" },
    ],
  },
  {
    title: "Assurance",
    items: [
      { label: "Security & threat model", href: "/security/" },
      { label: "Comparisons", href: "/compare/" },
    ],
  },
  {
    title: "Resources",
    items: [
      { label: "GitHub repository", href: GITHUB_URL, external: true },
      { label: "SECURITY.md", href: GITHUB_URL + "/blob/main/SECURITY.md", external: true },
      { label: "tools-v0.json", href: "/schemas/tools-v0.json" },
      { label: "llms.txt", href: "/llms.txt" },
    ],
  },
];

export const FOOTER_NAV: readonly NavItem[] = [
  { label: "Quickstart", href: "/quickstart/" },
  { label: "Examples", href: "/examples/" },
  { label: "Deploy", href: "/deploy/" },
  { label: "CLI", href: "/cli/" },
  { label: "HTTP API", href: "/architecture/" },
  { label: "Protocol", href: "/protocol/" },
  { label: "Schemas", href: "/schemas/" },
  { label: "Security", href: "/security/" },
  { label: "Compare", href: "/compare/" },
  { label: "GitHub", href: GITHUB_URL, external: true },
  { label: "llms.txt", href: "/llms.txt" },
];
