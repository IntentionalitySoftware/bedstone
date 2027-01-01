import { err, type BedstoneError, type Result } from "@bedstone/core";

/** A problem with how the CLI was used or with its surroundings. It says nothing about an artifact. */
export interface CliError {
  readonly code: "CliError";
  readonly message: string;
  /** Present when a host may have accepted an artifact although no usable answer arrived. */
  readonly outcome?: "unknown";
}

export type Failure = BedstoneError | CliError;
export type CliResult<T> = Result<T, Failure>;

export function fail(message: string): { readonly ok: false; readonly error: CliError } {
  return err({ code: "CliError", message });
}

/** Carries a failure out of a callback that core calls and that has no result to return it in. */
export class Failed extends Error {
  constructor(readonly error: Failure) {
    super(error.message);
  }
}

export function reasonOf(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}

export function errnoOf(cause: unknown): string | undefined {
  return (cause as NodeJS.ErrnoException | null)?.code;
}

/** What a command prints. */
export interface Output {
  /** Printed in canonical form with `--json`. */
  readonly value: unknown;
  /** Printed without `--json`. Each item becomes exactly one line of escaped text. */
  readonly lines: readonly string[];
  /** Printed as it is, with or without `--json`. */
  readonly raw?: string;
  /** Defaults to 0. */
  readonly exitCode?: number;
}
