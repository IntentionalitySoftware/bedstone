/** Small combinators for static validation. A check returns undefined, or what is wrong and where. */

export interface Problem {
  readonly path: string;
  readonly message: string;
}
export type Check = (value: unknown, path: string) => Problem | undefined;
export type Members = Readonly<Record<string, unknown>>;

export const MAX_INTEGER = Number.MAX_SAFE_INTEGER;

export function problem(path: string, message: string): Problem {
  return { path, message };
}

export function isObject(value: unknown): value is Members {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Reads an own member, so that a name such as "constructor" never resolves to the prototype. */
export function own<T>(members: Readonly<Record<string, T>> | undefined, name: string): T | undefined {
  return members !== undefined && Object.hasOwn(members, name) ? members[name] : undefined;
}

export function text(what: string, test: (value: string) => boolean): Check {
  return (value, path) =>
    typeof value === "string" && test(value) ? undefined : problem(path, `Expected ${what}`);
}

export function textUpTo(maxLength: number): Check {
  return text(`a string of at most ${maxLength} code units`, (value) => value.length <= maxLength);
}

export function matching(what: string, pattern: RegExp): Check {
  return text(what, (value) => pattern.test(value));
}

export function oneOf(values: readonly string[]): Check {
  return text(`one of ${values.join(", ")}`, (value) => values.includes(value));
}

export function integer(min = 0, max = MAX_INTEGER): Check {
  return (value, path) =>
    Number.isSafeInteger(value) && (value as number) >= min && (value as number) <= max
      ? undefined
      : problem(path, `Expected an integer from ${min} to ${max}`);
}

export const boolean: Check = (value, path) =>
  typeof value === "boolean" ? undefined : problem(path, "Expected a boolean");

/** An array whose items are distinct by `key`, or by value when `key` is omitted. */
export function list(
  item: Check,
  limits: { readonly min?: number; readonly max?: number },
  key: ((item: never) => unknown) | "repeatable" = (value: unknown) => value,
): Check {
  const { min = 0, max = MAX_INTEGER } = limits;
  return (value, path) => {
    if (!Array.isArray(value)) return problem(path, "Expected an array");
    if (value.length < min || value.length > max) return problem(path, `Expected ${min} to ${max} items`);
    const seen = new Set<unknown>();
    for (let i = 0; i < value.length; i++) {
      const found = item(value[i], `${path}[${i}]`);
      if (found) return found;
      if (key === "repeatable") continue;
      const identity = key(value[i] as never);
      if (seen.has(identity)) return problem(`${path}[${i}]`, "Repeated item");
      seen.add(identity);
    }
    return undefined;
  };
}

/** For a list of strings that passed: each is greater than the one before, by UTF-16 code units. */
export const ascending: Check = (value, path) => {
  const items = value as readonly string[];
  const at = items.findIndex((item, i) => i > 0 && item <= items[i - 1]!);
  return at === -1 ? undefined : problem(`${path}[${at}]`, "Items are not in ascending order");
};

/** An object used as a map from names to values. */
export function map(
  name: Check,
  member: Check,
  limits: { readonly min?: number; readonly max?: number } = {},
): Check {
  const { min = 0, max = MAX_INTEGER } = limits;
  return (value, path) => {
    if (!isObject(value)) return problem(path, "Expected an object");
    const names = Object.keys(value);
    if (names.length < min || names.length > max) return problem(path, `Expected ${min} to ${max} members`);
    for (const key of names) {
      const found = name(key, `${path}.${key}`) ?? member(value[key], `${path}.${key}`);
      if (found) return found;
    }
    return undefined;
  };
}

/** Without the members whose value is undefined, which count as absent in an options object. */
export function defined<T>(options: T): T {
  if (!isObject(options)) return options;
  return Object.fromEntries(Object.entries(options).filter(([, value]) => value !== undefined)) as T;
}

/**
 * A closed object. Every member must be declared, and every member not in `optional` must be present.
 * A declared member whose value is undefined is absent. JSON text never holds one.
 */
export function object(required: Readonly<Record<string, Check>>, optional: Readonly<Record<string, Check>> = {}): Check {
  return (value, path) => {
    if (!isObject(value)) return problem(path, "Expected an object");
    for (const name of Object.keys(required)) {
      if (own(value, name) === undefined) return problem(`${path}.${name}`, "Required member is missing");
    }
    for (const name of Object.keys(value)) {
      const check = own(required, name) ?? own(optional, name);
      if (check && value[name] === undefined) continue;
      const found = check ? check(value[name], `${path}.${name}`) : problem(`${path}.${name}`, "Unknown member");
      if (found) return found;
    }
    return undefined;
  };
}

/** Runs checks in order. Later checks may rely on the earlier ones having passed. */
export function all(...checks: readonly Check[]): Check {
  return (value, path) => {
    for (const check of checks) {
      const found = check(value, path);
      if (found) return found;
    }
    return undefined;
  };
}
