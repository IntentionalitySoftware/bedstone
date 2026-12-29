import { canonicalizeJcs, utf8Encode } from "../../packages/core/dist/index.js";
import {
  evaluateDifferentialCases,
  type DifferentialCase,
} from "./differential-cases.js";

async function readStdinText(): Promise<string> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? utf8Encode(chunk) : new Uint8Array(chunk));
  }
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(out);
}

const raw = await readStdinText();
const payload = JSON.parse(raw) as { cases: DifferentialCase[] };
const outcomes = await evaluateDifferentialCases(payload.cases);
const canon = canonicalizeJcs(outcomes);
if (!canon.ok) {
  console.error("Failed to canonicalize differential outcomes:", canon.error);
  process.exit(1);
}
process.stdout.write(canon.value);
