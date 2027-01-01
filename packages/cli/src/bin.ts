#!/usr/bin/env node
import { runCli } from "./cli.js";

// A reader such as `head` closes the pipe when it has enough, which is no error of ours.
process.stdout.on("error", (error: NodeJS.ErrnoException) => {
  if (error.code !== "EPIPE") throw error;
  process.exit();
});

const result = await runCli(process.argv.slice(2));
process.exitCode = result.exitCode;
