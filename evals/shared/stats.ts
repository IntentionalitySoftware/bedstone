/**
 * Latency statistics & Markdown table formatting utilities.
 * Runtime-agnostic: works identically in Node 24, Bun 1.4.4, and workerd.
 */
export interface LatencyStats {
  readonly count: number;
  readonly minMs: number;
  readonly meanMs: number;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly p99Ms: number;
  readonly maxMs: number;
  readonly totalMs: number;
  readonly opsPerSec: number;
}

export function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0]!;
  const idx = (p / 100) * (sorted.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  const frac = idx - lo;
  return sorted[lo]! * (1 - frac) + sorted[hi]! * frac;
}

export function computeLatencyStats(samplesMs: readonly number[]): LatencyStats {
  if (samplesMs.length === 0) {
    return {
      count: 0,
      minMs: 0,
      meanMs: 0,
      p50Ms: 0,
      p95Ms: 0,
      p99Ms: 0,
      maxMs: 0,
      totalMs: 0,
      opsPerSec: 0,
    };
  }
  const sorted = [...samplesMs].sort((a, b) => a - b);
  let sum = 0;
  for (const s of sorted) sum += s;
  const meanMs = sum / sorted.length;
  return {
    count: sorted.length,
    minMs: round4(sorted[0]!),
    meanMs: round4(meanMs),
    p50Ms: round4(percentile(sorted, 50)),
    p95Ms: round4(percentile(sorted, 95)),
    p99Ms: round4(percentile(sorted, 99)),
    maxMs: round4(sorted[sorted.length - 1]!),
    totalMs: round4(sum),
    opsPerSec: meanMs > 0 ? round2(1000 / meanMs) : 0,
  };
}

export function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function round3(n: number): number {
  return Math.round(n * 1000) / 1000;
}

export function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

export function formatNum(n: number, decimals = 2): string {
  return n.toLocaleString("en-US", {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
}

export function formatMarkdownTable(
  headers: readonly string[],
  rows: readonly (readonly string[])[],
  alignments?: readonly ("left" | "right")[],
): string {
  const align = alignments ?? headers.map((_, i) => (i === 0 ? "left" : "right"));
  const widths = headers.map((h, i) => {
    let max = h.length;
    for (const r of rows) {
      const cell = r[i] ?? "";
      if (cell.length > max) max = cell.length;
    }
    return Math.max(max, 3);
  });

  const pad = (text: string, width: number, dir: "left" | "right") =>
    dir === "right" ? text.padStart(width, " ") : text.padEnd(width, " ");

  const sep = widths.map((w, i) =>
    align[i] === "right" ? "-".repeat(Math.max(w - 1, 2)) + ":" : ":" + "-".repeat(Math.max(w - 1, 2)),
  );

  const lines = [
    "| " + headers.map((h, i) => pad(h, widths[i]!, align[i]!)).join(" | ") + " |",
    "| " + sep.join(" | ") + " |",
    ...rows.map(
      (r) =>
        "| " +
        headers.map((_, i) => pad(r[i] ?? "", widths[i]!, align[i]!)).join(" | ") +
        " |",
    ),
  ];
  return lines.join("\n");
}
