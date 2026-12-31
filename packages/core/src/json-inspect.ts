const LONE_SURROGATE_RE = /\p{Surrogate}/u;
const NUMBER_RE = /^-?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/;

export interface JsonInspection {
  /** Nesting depth of the deepest value, counting the root as 0. */
  readonly depth: number;
  /**
   * True when `JSON.parse` keeps everything the text says: no object repeats a key, no string
   * holds an unpaired UTF-16 surrogate, and every number is within ±(2^53 - 1) and survives
   * conversion to a double exactly.
   */
  readonly lossless: boolean;
}

/** Reduces a JSON number literal to a form that is equal exactly when the unsigned decimal values are. */
function unsignedDecimal(literal: string): string {
  const [, whole = "", fraction = "", exponent = "0"] = NUMBER_RE.exec(literal) ?? [];
  const digits = whole + fraction;
  let start = 0;
  while (digits[start] === "0") start++;
  let end = digits.length;
  while (end > start && digits[end - 1] === "0") end--;
  if (start === end) return "0";
  return `${digits.slice(start, end)}e${Number(exponent) - fraction.length + digits.length - end}`;
}

function isLosslessNumber(literal: string): boolean {
  const value = Number(literal);
  return (
    Math.abs(value) <= Number.MAX_SAFE_INTEGER &&
    unsignedDecimal(literal) === unsignedDecimal(String(value))
  );
}

/** Inspects `text`, which must already be known to be valid JSON. */
export function inspectJson(text: string): JsonInspection {
  // One entry per open container: the keys seen so far in an object, or null for an array.
  const open: Array<Set<string> | null> = [];
  let expectKey = false;
  let depth = 0;
  let lossless = true;

  let i = 0;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === "{" || ch === "[") {
      depth = Math.max(depth, open.length);
      open.push(ch === "{" ? new Set() : null);
      expectKey = ch === "{";
      i++;
    } else if (ch === "}" || ch === "]") {
      open.pop();
      expectKey = false;
      i++;
    } else if (ch === ",") {
      expectKey = open[open.length - 1] !== null;
      i++;
    } else if (ch === '"') {
      let end = i + 1;
      while (text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      const value = JSON.parse(text.slice(i, end + 1)) as string;
      if (LONE_SURROGATE_RE.test(value)) lossless = false;
      if (expectKey) {
        const keys = open[open.length - 1]!;
        if (keys.has(value)) lossless = false;
        keys.add(value);
        expectKey = false;
      } else {
        depth = Math.max(depth, open.length);
      }
      i = end + 1;
    } else if (/[-0-9a-z]/.test(ch)) {
      let end = i + 1;
      while (end < text.length && /[-+.0-9a-zA-Z]/.test(text[end]!)) end++;
      depth = Math.max(depth, open.length);
      if (!/[a-z]/.test(ch) && !isLosslessNumber(text.slice(i, end))) lossless = false;
      i = end;
    } else {
      i++;
    }
  }
  return { depth, lossless };
}
