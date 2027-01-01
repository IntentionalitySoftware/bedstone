/** Times accepted writes over HTTP against the Cloudflare host in a local workerd, as the log grows. */
import { parseArgs } from "node:util";
import * as core from "../../packages/core/dist/index.js";
import { issueTokenHs256 } from "../../packages/cloudflare/dist/tokens.js";
// @ts-expect-error The kit is plain JavaScript, shared with the conformance generator.
import { createKit } from "../../packages/core/scripts/kit.mjs";
import { computeLatencyStats, formatMarkdownTable, formatNum } from "../shared/stats.js";
import { HMAC_SECRET, startEvalWorker } from "../shared/wrangler-host.js";

const { values: flags } = parseArgs({ options: { artifacts: { type: "string", default: "2000" }, samples: { type: "string", default: "50" } } });
const [artifacts, samples] = [Number(flags.artifacts), Number(flags.samples)];

const worker = await startEvalWorker({ repoMaxRequestsPerWindow: 1e9, repoMaxWritesPerWindow: 1e9, signerMaxWritesPerWindow: 1e9 });
try {
  const now = Date.now();
  const scopes = ["read", "stage", "approve", "record", "promote"] as const;
  const token = await issueTokenHs256({ repoKey: "bench", subject: "bench", scopes, issuedAt: now - 1_000, expiresAt: now + 3_600_000 }, HMAC_SECRET);
  const base = new URL("/repos/bench", await worker.url).href;
  const kit = createKit(core);
  const files = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`docs/${i}.md`, `# ${i}\n`]));
  const log = await kit.start({ keys: { founder: { profile: "ml-dsa-65", roles: ["promoter", "steward", "observer"] } }, files }, { at: now - 1_800_000 });
  const uploaded = new Set<string>();

  async function send(method: string, path: string, body: string | Uint8Array): Promise<number> {
    const start = performance.now();
    const response = await fetch(base + path, { method, body: body as BodyInit, headers: { authorization: `Bearer ${token}` } });
    const text = await response.text();
    if (!response.ok) throw new Error(`${method} ${path} answered ${response.status}: ${text}`);
    return performance.now() - start;
  }
  /** Submits the last artifact of the log, after the blobs it is the first to name. */
  async function submit(): Promise<number> {
    for (const [sha256, bytes] of log.blobs) {
      if (uploaded.has(sha256)) continue;
      await send("PUT", "/blobs", bytes);
      uploaded.add(sha256);
    }
    const { artifact } = log.entries.at(-1);
    return send("POST", artifact.kind === "inception" ? "/inception" : "/artifacts", kit.jcs(artifact));
  }
  await submit();

  async function sample(write: (i: number) => Promise<unknown>): Promise<string> {
    const times: number[] = [];
    for (let i = 0; i < samples; i++) {
      await write(i);
      times.push(await submit());
    }
    const { p50Ms, p95Ms } = computeLatencyStats(times);
    return `${formatNum(p50Ms)} / ${formatNum(p95Ms)}`;
  }
  const rows: string[][] = [];
  for (const length of [0, Math.floor(artifacts / 2), artifacts]) {
    while (log.entries.length < length) {
      await log.record({ topic: "note" });
      await submit();
    }
    const held = log.entries.length;
    const commits = await sample((i) => log.commit({ delta: { set: { "docs/0.md": `# ${held} ${i}\n` } } }));
    const records = await sample(() => log.record({ topic: "note" }));
    rows.push([formatNum(held, 0), commits, records]);
  }
  console.log("Milliseconds from request to answer, p50 / p95, with an ML-DSA-65 key\n");
  console.log(formatMarkdownTable(["Artifacts in the log", "commit", "record"], rows));
} finally {
  await worker.dispose();
}
