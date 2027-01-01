import type { RemoteConfig } from "./remote.js";

export interface CliIo {
  readonly cwd: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly writeStdout: (chunk: string) => void;
  readonly writeStderr: (chunk: string) => void;
  readonly readStdin: () => Promise<Uint8Array>;
  readonly now: () => number;
  readonly fetch: typeof globalThis.fetch;
}

export interface CliRunResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  /** The value that `--json` printed. */
  readonly json?: unknown;
}

export interface Globals {
  readonly json: boolean;
  /** The directory that holds `.bedstone`. */
  readonly dir: string;
  readonly bundle?: string;
  readonly remote?: RemoteConfig;
  readonly expectedId?: string;
  /** Read from a verified copy of the remote log instead of trusting what the host computes. */
  readonly verifyRemote: boolean;
}

export interface Context {
  readonly io: CliIo;
  readonly globals: Globals;
  /** Prints one line of escaped text on stderr. */
  warn(line: string): void;
}

async function readAll(stream: AsyncIterable<Uint8Array | string>): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of stream) chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  return new Uint8Array(Buffer.concat(chunks));
}

export function createProcessIo(overrides: Partial<CliIo> = {}): CliIo {
  return {
    cwd: process.cwd(),
    env: process.env,
    writeStdout: (chunk) => void process.stdout.write(chunk),
    writeStderr: (chunk) => void process.stderr.write(chunk),
    readStdin: () => readAll(process.stdin),
    now: () => Date.now(),
    fetch: globalThis.fetch,
    ...overrides,
  };
}
