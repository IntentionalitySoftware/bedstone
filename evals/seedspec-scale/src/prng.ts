/**
 * Deterministic seeded PRNG (Mulberry32) and realistic SeedSpec content synthesis helpers.
 * Designed so generated Markdown, YAML, JSON Schema, DTCG tokens, and CSV/JSON fixtures
 * have realistic linguistic & structural entropy (compressing ~25-42% under DEFLATE,
 * matching real SeedSpec packages rather than trivial repeated-line padding).
 */

export interface SeededRng {
  next(): number;
  int(min: number, maxInclusive: number): number;
  pick<T>(items: readonly T[]): T;
  bool(probability?: number): boolean;
  hex(length: number): string;
}

export function createRng(seed: number): SeededRng {
  let state = seed >>> 0;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int(min: number, maxInclusive: number): number {
      return min + Math.floor(next() * (maxInclusive - min + 1));
    },
    pick<T>(items: readonly T[]): T {
      return items[Math.floor(next() * items.length)]!;
    },
    bool(probability = 0.5): boolean {
      return next() < probability;
    },
    hex(length: number): string {
      const chars = "0123456789abcdef";
      let out = "";
      for (let i = 0; i < length; i++) {
        out += chars[Math.floor(next() * 16)]!;
      }
      return out;
    },
  };
}

const DOMAIN_SUBJECTS = [
  "ledger reconciliation",
  "loudness normalization",
  "caption readability",
  "approval quorum enforcement",
  "policy inheritance",
  "billing invoice settlement",
  "workflow retry budget",
  "schema drift detection",
  "webhook idempotency",
  "entitlement provisioning",
  "artifact lineage verification",
  "tenant isolation boundary",
  "design token binding",
  "scheduled digest delivery",
  "streaming export pagination",
  "media transcoding pipeline",
  "audit trail compaction",
  "role revocation window",
  "rate-limit circuit breaker",
  "evidence receipt attestation",
] as const;

const DOMAIN_VERBS = [
  "validates",
  "enforces",
  "normalizes",
  "reconciles",
  "materializes",
  "verifies",
  "partitions",
  "snapshots",
  "audits",
  "canonicalizes",
  "schedules",
  "isolates",
  "throttles",
  "correlates",
  "renders",
  "compiles",
] as const;

const DOMAIN_OBJECTS = [
  "immutable signed manifests",
  "deterministic JSON payloads",
  "customer account balances",
  "multi-region worker queues",
  "versioned configuration variables",
  "hidden acceptance fixtures",
  "role-scoped capability tokens",
  "timed subtitle tracks",
  "per-mode DTCG color tokens",
  "parent-pinned policy snapshots",
  "external service prerequisites",
  "human review checkpoints",
  "content-addressed blob references",
  "monotonically ordered state transitions",
  "offline verification bundles",
  "structured diagnostic summaries",
] as const;

const DOMAIN_CONSTRAINTS = [
  "without mutating prior history or relying on ambient network calls",
  "while preserving exact byte-level reproducibility across Node, Bun, and Workers",
  "under strict parent-policy verification with zero self-authorization",
  "within bounded memory and latency budgets per tenant workspace",
  "failing closed whenever digest verification or schema validation diverges",
  "recording machine-readable provenance anchors tied to success criteria",
  "ensuring idempotent replay even after transient transport retries",
  "keeping operator recovery instructions explicit, localized, and auditable",
  "respecting caller-provided configuration overrides before vendor defaults",
  "emitting typed refusal diagnostics instead of untyped runtime exceptions",
] as const;

const DOMAIN_METRICS = [
  "p99 latency below 120ms",
  "zero silent data truncation",
  "strictly monotonic epoch timestamps",
  "100% SHA-256 content-address parity",
  "bounded retry ceiling of 3 attempts",
  "deterministic UTF-16 key ordering",
  "explicit human passkey confirmation",
  "complete offline auditability",
] as const;

export function synthesizeProseParagraph(
  rng: SeededRng,
  topic: string,
  sentences = 4,
): string {
  const out: string[] = [];
  for (let i = 0; i < sentences; i++) {
    const subj = rng.pick(DOMAIN_SUBJECTS);
    const verb = rng.pick(DOMAIN_VERBS);
    const obj = rng.pick(DOMAIN_OBJECTS);
    const constraint = rng.pick(DOMAIN_CONSTRAINTS);
    const metric = rng.pick(DOMAIN_METRICS);
    if (i === 0) {
      out.push("The " + topic + " subsystem " + verb + " " + obj + " for " + subj + " " + constraint + ".");
    } else if (i % 2 === 1) {
      out.push("During " + subj + ", the implementation " + verb + " " + obj + ", targeting " + metric + " (" + constraint + ").");
    } else {
      out.push("Operators reviewing " + topic + " expect " + metric + "; any deviation in " + subj + " " + verb + " " + obj + ".");
    }
  }
  return out.join(" ");
}

export function synthesizeMarkdownBody(
  rng: SeededRng,
  title: string,
  topic: string,
  criteriaIds: readonly string[],
  targetBytes: number,
  extraKeywords: readonly string[] = [],
): string {
  const chunks: string[] = ["# " + title + "\n\n"];
  if (extraKeywords.length > 0) {
    chunks.push("> Domain focus: " + extraKeywords.join(", ") + ". Authoritative SeedSpec 0.6 prose.\n\n");
  }
  chunks.push(synthesizeProseParagraph(rng, topic, 4) + "\n\n");

  let size = chunks.reduce((acc, s) => acc + s.length, 0);
  let sectionIdx = 0;
  const refusalCodes = ["DigestMismatch", "HeadMismatch", "QuorumNotMet", "BindingMismatch", "InvalidManifest"] as const;
  while (size < targetBytes) {
    const crit = criteriaIds[sectionIdx % criteriaIds.length];
    const anchor = crit && sectionIdx < criteriaIds.length ? " [success:" + crit + "]" : "";
    const focus = rng.pick(DOMAIN_SUBJECTS);
    const heading = "## " + String(sectionIdx + 1) + ". " + focus[0]!.toUpperCase() + focus.slice(1) + anchor + "\n\n";
    const p1 = synthesizeProseParagraph(rng, topic + " (" + focus + ")", 3) + "\n\n";
    const bullets =
      "- **Invariant " + String(sectionIdx + 1) + ".a:** " + rng.pick(DOMAIN_METRICS) + " when handling " + rng.pick(DOMAIN_OBJECTS) + ".\n" +
      "- **Invariant " + String(sectionIdx + 1) + ".b:** Refusal code `" + rng.pick(refusalCodes) + "` triggers if " + focus + " diverges.\n" +
      "- **Evidence anchor:** Record deterministic receipt `rcpt-" + rng.hex(8) + "` for " + topic + ".\n\n";
    const block = heading + p1 + bullets;
    chunks.push(block);
    size += block.length;
    sectionIdx++;
  }
  return chunks.join("");
}

export function synthesizeJsonFixture(
  rng: SeededRng,
  suiteId: string,
  domain: string,
  targetBytes: number,
): string {
  const header = '{"suite_id":' + JSON.stringify(suiteId) + ',"domain":' + JSON.stringify(domain) + ',"protocol":"0.6","cases":[';
  const footer = "]}\n";
  const items: string[] = [];
  let bytes = header.length + footer.length;
  let idx = 0;
  const regions = ["iad", "dfw", "fra", "sin", "sjc", "lhr"] as const;
  const tagsPool = ["eval", "policy", "regression", "contract", "canary"] as const;
  const statuses = ["pass", "refuse", "warn"] as const;
  while (bytes < targetBytes) {
    const subj = rng.pick(DOMAIN_SUBJECTS);
    const obj = rng.pick(DOMAIN_OBJECTS);
    const verb = rng.pick(DOMAIN_VERBS);
    const entry = JSON.stringify({
      case_id: suiteId + "-case-" + String(idx + 1).padStart(4, "0"),
      scenario: subj + " " + verb + " " + obj,
      seed_token: rng.hex(16),
      inputs: {
        tenant: "org-" + String(rng.int(100, 999)),
        region: rng.pick(regions),
        budget_cents: rng.int(50, 250000),
        retry_limit: rng.int(1, 5),
        strict_mode: rng.bool(0.8),
        tags: [domain, rng.pick(tagsPool), "v" + String(rng.int(1, 9))],
      },
      expected: {
        status: rng.pick(statuses),
        metric_target: rng.pick(DOMAIN_METRICS),
        max_latency_ms: rng.int(15, 450),
        digest_prefix: rng.hex(12),
      },
    });
    const piece = (idx === 0 ? "" : ",\n") + entry;
    items.push(piece);
    bytes += piece.length;
    idx++;
  }
  return header + items.join("") + footer;
}

export function synthesizeCsvFixture(
  rng: SeededRng,
  tableName: string,
  targetBytes: number,
): string {
  const header = "record_id,table,region,category,amount_cents,latency_ms,status,checksum,notes\n";
  const rows: string[] = [header];
  let bytes = header.length;
  let i = 0;
  const regions = ["us-east", "us-central", "eu-west", "ap-south"] as const;
  const cats = ["billing", "media", "policy", "auth", "sync", "audit"] as const;
  const statuses = ["verified", "staged", "promoted", "flagged"] as const;
  while (bytes < targetBytes) {
    const row =
      "rec_" + String(i + 1).padStart(6, "0") + "," + tableName + "," +
      rng.pick(regions) + "," + rng.pick(cats) + "," +
      String(rng.int(10, 999999)) + "," + String(rng.int(3, 850)) + "," +
      rng.pick(statuses) + "," + rng.hex(16) + "," +
      JSON.stringify(rng.pick(DOMAIN_SUBJECTS) + " " + rng.pick(DOMAIN_VERBS) + " " + rng.pick(DOMAIN_OBJECTS)) + "\n";
    rows.push(row);
    bytes += row.length;
    i++;
  }
  return rows.join("");
}
