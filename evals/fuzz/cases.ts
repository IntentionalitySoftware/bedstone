import { canonicalizeJcs, verifyBundle } from "../../packages/core/dist/index.js";
import type { SeededPrng } from "../shared/prng.js";

export interface FuzzCase {
  readonly id: string;
  readonly mutation: string;
  /** A bundle as base64, because a mutation can leave bytes that are not UTF-8. */
  readonly bundle: string;
}

/** The complete result of verifying a case. `threw` is always a defect: core returns expected failures. */
export interface Outcome {
  readonly result?: string;
  readonly fingerprint?: string;
  readonly code?: string;
  readonly threw?: string;
}

const fromBase64 = (text: string): Uint8Array => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));

/** Runs in Node, in Bun, and in workerd. */
export async function evaluateCases(cases: readonly FuzzCase[]): Promise<readonly Outcome[]> {
  const outcomes: Outcome[] = [];
  for (const { bundle } of cases) {
    try {
      const verified = await verifyBundle(fromBase64(bundle), { verifyBlobs: true });
      if (!verified.ok) {
        outcomes.push({ code: verified.error.code });
        continue;
      }
      const { result } = verified.value;
      const canonical = canonicalizeJcs(JSON.parse(JSON.stringify(result)));
      if (!canonical.ok) throw new Error(canonical.error.message);
      outcomes.push({ result: canonical.value, fingerprint: `${result.repoId} ${result.fingerprint.stateFingerprint}` });
    } catch (cause) {
      outcomes.push({ threw: String(cause) });
    }
  }
  return outcomes;
}

type Json = null | boolean | number | string | Json[] | Members;
interface Members {
  [name: string]: Json;
}

const ODD_VALUES: readonly Json[] = [null, true, -1, 0, 1.5, 2 ** 53, "", "main", "ab".repeat(32), [], {}];

/** Changes one member, at any depth, of one record. */
function editRecord(line: string, random: SeededPrng): string {
  const record = JSON.parse(line) as Members;
  // An array is edited through its indexes.
  let at = record;
  for (;;) {
    const names = Object.keys(at);
    if (names.length === 0) return JSON.stringify(record);
    const name = random.pick(names);
    const value = at[name]!;
    if (value !== null && typeof value === "object" && random.bool(0.8)) {
      at = value as Members;
      continue;
    }
    if (random.bool(0.3)) {
      if (Array.isArray(at)) at.splice(Number(name), 1);
      else delete at[name];
    } else if (typeof value === "string" && value !== "" && random.bool(0.6)) {
      const index = random.int(value.length);
      at[name] = value.slice(0, index) + random.pick(["A", "b", "0", "_"]) + value.slice(index + 1);
    } else if (typeof value === "number" && random.bool(0.6)) {
      at[name] = value + random.pick([-1, 1]);
    } else {
      at[name] = random.pick(ODD_VALUES);
    }
    return JSON.stringify(record);
  }
}

/** Object members in canonical order, so that an edit reaches the checks behind the canonical form. */
function canonical(line: string): string {
  const text = canonicalizeJcs(JSON.parse(line));
  return text.ok ? text.value : line;
}

const MUTATIONS: Readonly<Record<string, (lines: string[], random: SeededPrng) => string[]>> = {
  edit: (lines, random) => {
    const index = random.int(lines.length);
    return lines.with(index, canonical(editRecord(lines[index]!, random)));
  },
  "remove a record": (lines, random) => lines.toSpliced(random.int(lines.length), 1),
  "repeat a record": (lines, random) => {
    const index = random.int(lines.length);
    return lines.toSpliced(index, 0, lines[index]!);
  },
  "swap two records": (lines, random) => {
    const [a, b] = [random.int(lines.length), random.int(lines.length)];
    return lines.with(a, lines[b]!).with(b, lines[a]!);
  },
  "insert whitespace": (lines, random) => {
    const index = random.int(lines.length);
    return lines.with(index, lines[index]!.replace(":", ": "));
  },
};

/** Changes a valid bundle in one way. Some mutations leave it as it was. */
export function mutate(source: Uint8Array, random: SeededPrng): { readonly mutation: string; readonly bytes: Uint8Array } {
  if (random.bool(0.25)) {
    const bytes = source.slice();
    const at = random.int(bytes.length);
    if (random.bool()) return { mutation: "truncate", bytes: bytes.subarray(0, at) };
    bytes[at] = bytes[at]! ^ (1 << random.int(8));
    return { mutation: "flip a bit", bytes };
  }
  const mutation = random.bool(0.6) ? "edit" : random.pick(Object.keys(MUTATIONS));
  const lines = new TextDecoder().decode(source).trimEnd().split("\n");
  const changed = MUTATIONS[mutation]!(lines, random);
  return { mutation, bytes: new TextEncoder().encode(changed.map((line) => `${line}\n`).join("")) };
}
