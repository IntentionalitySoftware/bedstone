import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, expect } from "vitest";
import { runCli, type CliIo, type CliRunResult } from "../../src/index.js";

export const T0 = 1_798_700_000_000;

const directories: string[] = [];

afterAll(async () => {
  for (const directory of directories.splice(0)) await rm(directory, { recursive: true, force: true });
});

export interface CliFailure {
  readonly code: string;
  readonly message: string;
  readonly [detail: string]: unknown;
}

/** A temporary directory to run the CLI in, with a clock that advances one second for each reading. */
export class Workspace {
  now = T0;
  fetch: typeof globalThis.fetch = async () => {
    throw new Error("unexpected network access");
  };
  env: Readonly<Record<string, string>> = {};

  private constructor(readonly dir: string) {}

  static async create(): Promise<Workspace> {
    const dir = await mkdtemp(join(tmpdir(), "bedstone-cli-"));
    directories.push(dir);
    return new Workspace(dir);
  }

  path(...parts: readonly string[]): string {
    return join(this.dir, ...parts);
  }

  async write(path: string, content: string | Uint8Array): Promise<string> {
    const full = this.path(path);
    await mkdir(dirname(full), { recursive: true });
    await writeFile(full, content);
    return full;
  }

  io(overrides: Partial<CliIo> = {}): Partial<CliIo> {
    return {
      cwd: this.dir,
      env: this.env,
      writeStdout() {},
      writeStderr() {},
      readStdin: async () => new Uint8Array(),
      now: () => (this.now += 1000),
      fetch: this.fetch,
      ...overrides,
    };
  }

  run(args: readonly string[], overrides?: Partial<CliIo>): Promise<CliRunResult> {
    return runCli(args, this.io(overrides));
  }

  /** Runs a command that must succeed and returns what `--json` printed. */
  async json<T = Record<string, never>>(args: readonly string[], overrides?: Partial<CliIo>): Promise<T> {
    const result = await this.run([...args, "--json"], overrides);
    expect(result.exitCode, `bedstone ${args.join(" ")}\n${result.stdout}${result.stderr}`).toBe(0);
    return result.json as T;
  }

  /** Runs a command that must succeed and returns what it printed for people. */
  async text(args: readonly string[], overrides?: Partial<CliIo>): Promise<string> {
    const result = await this.run(args, overrides);
    expect(result.exitCode, `bedstone ${args.join(" ")}\n${result.stderr}`).toBe(0);
    return result.stdout;
  }

  /** Runs a command that must fail and returns its error. */
  async failure(args: readonly string[], overrides?: Partial<CliIo>): Promise<CliFailure> {
    const result = await this.run([...args, "--json"], overrides);
    expect(result.exitCode, `bedstone ${args.join(" ")}\n${result.stdout}`).toBe(1);
    const { ok, error } = result.json as { readonly ok: boolean; readonly error: CliFailure };
    expect(ok).toBe(false);
    return error;
  }
}

export interface Appended {
  readonly digest: string;
  readonly repoId: string;
  readonly seq: number;
  readonly [detail: string]: unknown;
}
