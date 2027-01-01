import { readInput } from "../shared/runtimes.js";
import { runCoreBench, type CoreBenchInput } from "./core-suite.js";

process.stdout.write(JSON.stringify(await runCoreBench(await readInput<CoreBenchInput>())));
