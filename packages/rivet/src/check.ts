import { isRefName, isTreePath } from "@bedstone/core";
import { invalidRequest, type Refusal } from "./errors.js";

export type Check = (value: unknown) => boolean;

export const matches =
  (pattern: RegExp): Check =>
  (value) =>
    typeof value === "string" && pattern.test(value);
export const integer =
  (min = 0, max = Number.MAX_SAFE_INTEGER): Check =>
  (value) =>
    Number.isSafeInteger(value) && (value as number) >= min && (value as number) <= max;
export const text =
  (min: number, max: number): Check =>
  (value) =>
    typeof value === "string" && value.length >= min && value.length <= max;
export const oneOf =
  (values: readonly string[]): Check =>
  (value) =>
    values.includes(value as string);
/** A non-empty array of distinct values. */
export const distinct =
  (check: Check): Check =>
  (value) =>
    Array.isArray(value) && value.length > 0 && value.every(check) && new Set(value).size === value.length;

export const digest = matches(/^[0-9a-f]{64}$/);
export const repoId = matches(/^bedstone:[0-9a-f]{64}$/);
export const logId = matches(/^[a-f0-9]{32}$/);
export const fingerprint = matches(/^sha256:[0-9a-f]{64}$/);
export const keyId = matches(/^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$/);
export const refName: Check = isRefName;
export const pathPrefix: Check = (value) => isTreePath(value) && (value as string).length <= 4096;
export const boolean: Check = (value) => typeof value === "boolean";
/** A value that core checks itself. */
export const any: Check = () => true;

export interface Shape {
  readonly required?: Readonly<Record<string, Check>>;
  readonly optional?: Readonly<Record<string, Check>>;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof Uint8Array);
}

/** Checks a closed object. Any client can send any value, so an unknown member is refused instead of ignored. */
export function checkShape(value: unknown, { required = {}, optional = {} }: Shape): Refusal | undefined {
  if (!isRecord(value)) return invalidRequest("The request is an object");
  for (const name of Object.keys(required)) {
    if (value[name] === undefined) return invalidRequest(`"${name}" is required`, name);
  }
  for (const [name, member] of Object.entries(value)) {
    const check = Object.hasOwn(required, name) ? required[name] : Object.hasOwn(optional, name) ? optional[name] : undefined;
    if (!check) return invalidRequest(`"${name}" is not a parameter of this request`, name);
    if (member !== undefined && !check(member)) return invalidRequest(`"${name}" has a malformed value`, name);
  }
  return undefined;
}
