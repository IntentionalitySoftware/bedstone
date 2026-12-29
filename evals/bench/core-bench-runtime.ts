import { parseCliFlagInt } from "../shared/prng.js";
import { runCoreBenchSuite } from "./core-bench-suite.js";

const minBatchMs = parseCliFlagInt(process.argv, "batch-ms", 200);
const bunObj = (globalThis as unknown as { Bun?: { version?: string } }).Bun;
const runtimeLabel = bunObj
  ? `Bun ${bunObj.version ?? ""}`
  : `Node ${process.version}`;

const report = await runCoreBenchSuite(runtimeLabel, minBatchMs);
process.stdout.write(JSON.stringify(report));
