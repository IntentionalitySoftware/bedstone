import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

/** Runs a compiled module of `dist/` in Node or in Bun, with `input` as JSON on standard input, and parses what it prints. */
export function runIn<T>(runtime: "node" | "bun", module: string, input: unknown): T {
  const path = fileURLToPath(new URL(`../${module}`, import.meta.url));
  const args = runtime === "node" ? ["--no-warnings", path] : [path];
  const { status, stdout, stderr, error } = spawnSync(runtime, args, { input: JSON.stringify(input), encoding: "utf8", maxBuffer: 2 ** 30 });
  if (error) throw error;
  if (status !== 0) throw new Error(`${runtime} ${module} failed:\n${stderr}`);
  return JSON.parse(stdout) as T;
}

export async function readInput<T>(): Promise<T> {
  let text = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) text += chunk;
  return JSON.parse(text) as T;
}
