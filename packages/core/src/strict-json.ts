import { err, invalid, ok, type Result } from "./errors.js";

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | readonly JsonValue[]
  | { readonly [name: string]: JsonValue };

/** The deepest permitted value of a protocol object, with the top-level value at depth 0 (§2.2). */
export const MAX_JSON_DEPTH = 128;

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const PLAIN_RUN = /[^"\\\u0000-\u001f]*/y;
const LONE_SURROGATE = /\p{Surrogate}/u;
const ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  "\\": "\\",
  "/": "/",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
};

/** Assigns an own data member. A plain assignment to "__proto__" would change the prototype instead. */
export function setMember(target: object, name: string, value: unknown): void {
  if (name === "__proto__") {
    Object.defineProperty(target, name, {
      value,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  } else {
    (target as Record<string, unknown>)[name] = value;
  }
}

class Parser {
  private position = 0;
  /** The first problem found. Set once; every method returns undefined after it is set. */
  problem: string | undefined;

  constructor(
    private readonly text: string,
    private readonly maxDepth: number,
  ) {}

  parse(): JsonValue | undefined {
    const value = this.value(0);
    if (this.problem !== undefined) return undefined;
    this.whitespace();
    if (this.position !== this.text.length) return this.fail("Unexpected text after the JSON value");
    return value;
  }

  private fail(problem: string): undefined {
    this.problem ??= `${problem} at offset ${this.position}`;
    return undefined;
  }

  private whitespace(): void {
    for (;;) {
      const code = this.text.charCodeAt(this.position);
      if (code !== 0x20 && code !== 0x0a && code !== 0x0d && code !== 0x09) return;
      this.position++;
    }
  }

  private value(depth: number): JsonValue | undefined {
    if (depth > this.maxDepth) return this.fail(`Nesting is deeper than ${this.maxDepth}`);
    this.whitespace();
    switch (this.text[this.position]) {
      case "{":
        return this.object(depth);
      case "[":
        return this.array(depth);
      case '"':
        return this.string();
      case "t":
        return this.literal("true", true);
      case "f":
        return this.literal("false", false);
      case "n":
        return this.literal("null", null);
      default:
        return this.number();
    }
  }

  private literal<T extends JsonValue>(word: string, value: T): T | undefined {
    if (!this.text.startsWith(word, this.position)) return this.fail("Unexpected token");
    this.position += word.length;
    return value;
  }

  private number(): number | undefined {
    NUMBER.lastIndex = this.position;
    const match = NUMBER.exec(this.text);
    if (match === null) return this.fail("Unexpected token");
    const value = Number(match[0]);
    if (!Number.isFinite(value)) return this.fail("Number is outside the range of a double");
    this.position = NUMBER.lastIndex;
    return value;
  }

  private string(): string | undefined {
    this.position++;
    let out = "";
    for (;;) {
      PLAIN_RUN.lastIndex = this.position;
      out += PLAIN_RUN.exec(this.text)![0];
      this.position = PLAIN_RUN.lastIndex;
      const ch = this.text[this.position];
      if (ch === '"') {
        this.position++;
        break;
      }
      if (ch !== "\\") return this.fail("Unterminated string or unescaped control character");
      const escape = this.text[this.position + 1] ?? "";
      if (escape === "u") {
        const hex = this.text.slice(this.position + 2, this.position + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) return this.fail("Invalid unicode escape");
        out += String.fromCharCode(Number.parseInt(hex, 16));
        this.position += 6;
      } else {
        const decoded = Object.hasOwn(ESCAPES, escape) ? ESCAPES[escape] : undefined;
        if (decoded === undefined) return this.fail("Invalid escape");
        out += decoded;
        this.position += 2;
      }
    }
    if (LONE_SURROGATE.test(out)) return this.fail("Unpaired surrogate");
    return out;
  }

  private array(depth: number): JsonValue[] | undefined {
    const out: JsonValue[] = [];
    this.position++;
    this.whitespace();
    if (this.text[this.position] === "]") {
      this.position++;
      return out;
    }
    for (;;) {
      const item = this.value(depth + 1);
      if (item === undefined) return undefined;
      out.push(item);
      this.whitespace();
      const ch = this.text[this.position];
      this.position++;
      if (ch === "]") return out;
      if (ch !== ",") return this.fail("Expected ',' or ']'");
    }
  }

  private object(depth: number): { [name: string]: JsonValue } | undefined {
    const out: { [name: string]: JsonValue } = {};
    this.position++;
    this.whitespace();
    if (this.text[this.position] === "}") {
      this.position++;
      return out;
    }
    for (;;) {
      this.whitespace();
      if (this.text[this.position] !== '"') return this.fail("Expected a member name");
      const name = this.string();
      if (name === undefined) return undefined;
      if (Object.hasOwn(out, name)) return this.fail("Repeated member name");
      this.whitespace();
      if (this.text[this.position] !== ":") return this.fail("Expected ':'");
      this.position++;
      const member = this.value(depth + 1);
      if (member === undefined) return undefined;
      setMember(out, name, member);
      this.whitespace();
      const ch = this.text[this.position];
      this.position++;
      if (ch === "}") return out;
      if (ch !== ",") return this.fail("Expected ',' or '}'");
    }
  }
}

/**
 * Parses JSON under the strict profile of §2.1: the RFC 8259 grammar, with repeated member names,
 * unpaired surrogates, and numbers outside the range of a double rejected at every depth.
 */
export function parseStrictJson(
  text: string,
  maxDepth: number = MAX_JSON_DEPTH,
): Result<JsonValue> {
  const parser = new Parser(text, maxDepth);
  const value = parser.parse();
  return value === undefined ? err(invalid(parser.problem ?? "Invalid JSON")) : ok(value);
}
