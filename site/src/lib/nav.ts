export interface NavItem {
  readonly label: string;
  readonly href: string;
  readonly external?: boolean;
}

export const SITE_URL = "https://bedstone.dev";
export const GITHUB_URL = "https://github.com/IntentionalitySoftware/bedstone";

export const TOP_NAV: readonly NavItem[] = [
  { label: "Overview", href: "/" },
  { label: "Protocol", href: "/protocol/" },
  { label: "Architecture", href: "/architecture/" },
  { label: "CLI", href: "/cli/" },
  { label: "Deploy", href: "/deploy/" },
  { label: "Schemas", href: "/schemas/" },
  { label: "Security", href: "/security/" },
  { label: "Compare", href: "/compare/" },
];

export const DOCS_SIDEBAR_GROUPS: readonly {
  readonly title: string;
  readonly items: readonly NavItem[];
}[] = [
  {
    title: "Documentation",
    items: [
      { label: "Protocol & verification", href: "/protocol/" },
      { label: "Storage & HTTP API", href: "/architecture/" },
      { label: "CLI reference", href: "/cli/" },
      { label: "Self-hosting on Cloudflare", href: "/deploy/" },
    ],
  },
  {
    title: "Contracts & Assurance",
    items: [
      { label: "Schemas & tool catalog", href: "/schemas/" },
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
  { label: "Protocol", href: "/protocol/" },
  { label: "Architecture", href: "/architecture/" },
  { label: "CLI", href: "/cli/" },
  { label: "Deploy", href: "/deploy/" },
  { label: "Schemas", href: "/schemas/" },
  { label: "Security", href: "/security/" },
  { label: "Compare", href: "/compare/" },
  { label: "GitHub", href: GITHUB_URL, external: true },
  { label: "llms.txt", href: "/llms.txt" },
];
