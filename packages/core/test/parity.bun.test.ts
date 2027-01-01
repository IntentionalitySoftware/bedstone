import { expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

it("runs the conformance suite on Bun", () => {
  const runner = fileURLToPath(new URL("../scripts/run-conformance.mjs", import.meta.url));
  const { status, stdout, stderr } = spawnSync(process.execPath, [runner], { encoding: "utf8" });
  expect(stderr).toBe("");
  expect(stdout).toStartWith("Bun ");
  expect(status).toBe(0);
}, 120_000);
