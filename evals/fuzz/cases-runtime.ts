import { readInput } from "../shared/runtimes.js";
import { evaluateCases, type FuzzCase } from "./cases.js";

process.stdout.write(JSON.stringify(await evaluateCases(await readInput<readonly FuzzCase[]>())));
