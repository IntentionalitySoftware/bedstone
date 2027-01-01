const SCALAR = /true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const WHITESPACE = /[ \t\r\n]*/y;
const DECIMAL = /^-?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/;
const LONE_SURROGATE = /\p{Surrogate}/u;

export interface JsonInspection {
  /** Nesting depth of the deepest value, counting the root as 0. */
  readonly depth: number;
  /** True when parsing keeps everything the text says (§19.4 rule 9). */
  readonly lossless: boolean;
}

const HEX4 = /^[0-9a-fA-F]{4}$/;

/**
 * Where the string that opens at `start` ends, after its closing quote, or undefined when it is not a JSON string. A
 * loop and not one regular expression: a file can hold millions of escapes, and each would take a frame of the stack.
 */
function endOfString(text: string, start: number): number | undefined {
  for (let at = start + 1; at < text.length; at++) {
    const code = text.charCodeAt(at);
    if (code === 0x22) return at + 1;
    if (code < 0x20) return undefined;
    if (code !== 0x5c) continue;
    at++;
    if (text[at] === "u") {
      if (!HEX4.test(text.slice(at + 1, at + 5))) return undefined;
      at += 4;
    } else if (at >= text.length || !'"\\/bfnrt'.includes(text[at]!)) {
      return undefined;
    }
  }
  return undefined;
}

/** Reduces a number token to a form that is equal exactly when the unsigned decimal values are. */
function unsignedDecimal(token: string): string {
  const [, whole = "", fraction = "", exponent = "0"] = DECIMAL.exec(token) ?? [];
  const digits = whole + fraction;
  let start = 0;
  while (digits[start] === "0") start++;
  let end = digits.length;
  while (end > start && digits[end - 1] === "0") end--;
  if (start === end) return "0";
  return `${digits.slice(start, end)}e${BigInt(exponent.replace("+", "")) - BigInt(fraction.length - digits.length + end)}`;
}

function isLosslessNumber(token: string): boolean {
  const value = Number(token);
  return Math.abs(value) <= Number.MAX_SAFE_INTEGER && unsignedDecimal(token) === unsignedDecimal(String(value));
}

/**
 * Checks `text` against the RFC 8259 grammar and measures it, or returns undefined when it is not
 * JSON. It keeps its own stack, so the nesting of an untrusted file cannot exhaust the call stack.
 */
export function inspectJson(text: string): JsonInspection | undefined {
  /** One item per open container: the names seen in an object, or null for an array. */
  const open: (Set<string> | null)[] = [];
  let expected: "value" | "value or ]" | "name" | "name or }" | "separator" = "value";
  let position = 0;
  let depth = 0;
  let lossless = true;
  const take = (pattern: RegExp): string | undefined => {
    pattern.lastIndex = position;
    const token = pattern.exec(text)?.[0];
    if (token !== undefined) position += token.length;
    return token;
  };
  const takeString = (): string | undefined => {
    const end = text[position] === '"' ? endOfString(text, position) : undefined;
    if (end === undefined) return undefined;
    const value = JSON.parse(text.slice(position, end)) as string;
    position = end;
    if (LONE_SURROGATE.test(value)) lossless = false;
    return value;
  };
  for (;;) {
    take(WHITESPACE);
    const ch = text[position];
    if (expected === "separator") {
      if (open.length === 0) return position === text.length ? { depth, lossless } : undefined;
      const names = open.at(-1)!;
      position++;
      if (ch === ",") expected = names ? "name" : "value";
      else if (ch === (names ? "}" : "]")) open.pop();
      else return undefined;
    } else if ((expected === "value or ]" && ch === "]") || (expected === "name or }" && ch === "}")) {
      position++;
      open.pop();
      expected = "separator";
    } else if (expected === "name" || expected === "name or }") {
      const name = takeString();
      const names = open.at(-1)!;
      take(WHITESPACE);
      if (name === undefined || text[position] !== ":") return undefined;
      position++;
      if (names.has(name)) lossless = false;
      names.add(name);
      expected = "value";
    } else {
      depth = Math.max(depth, open.length);
      if (ch === "{" || ch === "[") {
        position++;
        open.push(ch === "{" ? new Set() : null);
        expected = ch === "{" ? "name or }" : "value or ]";
        continue;
      }
      const token = ch === '"' ? takeString() : take(SCALAR);
      if (token === undefined) return undefined;
      if (ch !== '"' && !/^[a-z]/.test(token) && !isLosslessNumber(token)) lossless = false;
      expected = "separator";
    }
  }
}
