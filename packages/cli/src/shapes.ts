/**
 * The part of an answer that a command relies on. A member whose name ends in "?" can be missing, an array of one shape
 * is a list of it, and members that are not named can be anything, so a host may add some.
 */
type Shape = "string" | "integer" | "boolean" | "object" | readonly [Shape] | { readonly [name: string]: Shape };

function isObject(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fits(value: unknown, shape: Shape): boolean {
  if (shape === "integer") return Number.isSafeInteger(value);
  if (shape === "object") return isObject(value);
  if (typeof shape === "string") return typeof value === shape;
  if (Array.isArray(shape)) return Array.isArray(value) && value.every((item) => fits(item, shape[0] as Shape));
  return (
    isObject(value) &&
    Object.entries(shape).every(([name, member]) =>
      name.endsWith("?")
        ? value[name.slice(0, -1)] === undefined || fits(value[name.slice(0, -1)], member)
        : Object.hasOwn(value, name) && fits(value[name], member),
    )
  );
}

const FILE = { path: "string", sha256: "string", size: "integer", mode: "string" } as const;

/** The GET routes of §21.1 whose answers commands read, by path. `*` stands for one segment. */
const ROUTES: Readonly<Record<string, Shape>> = {
  "/artifacts/*": { seq: "integer", digest: "string", manifest: { kind: "string", "logLength?": "integer" } },
  "/blame": { lines: [{ origin: { digest: "string" }, authorKeyIds: ["string"] }], truncated: "boolean" },
  "/checkpoint": { checkpoint: "object", digest: "string", atSeq: "integer" },
  "/checkpoints": { checkpoints: [{ checkpoint: "object", digest: "string", atSeq: "integer" }], "nextAfterVersion?": "integer" },
  "/diff": { from: "string", to: "string" },
  "/explain": {
    subject: { kind: "string", digest: "string", authorKeyIds: ["string"] },
    basis: "object",
    status: "string",
    durable: "boolean",
    changes: ["object"],
    entries: ["object"],
    gates: ["object"],
    nextActions: ["object"],
    evidenceGaps: ["object"],
  },
  "/files": { digest: "string", files: [{ ...FILE, "bytes?": "string" }], "nextCursor?": "string" },
  "/fingerprint": { fingerprint: { stateFingerprint: "string" }, logId: "string", atSeq: "integer" },
  "/health": "object",
  "/log": [{ index: "integer", sha256: "string", size: "integer", appendedBy: "string", "type?": "string" }],
  "/refs": { activePolicyDigest: "string", refs: [{ ref: "string", mode: "string", "head?": "string" }] },
  "/repos": { repos: ["object"], "nextAfterRepoId?": "string" },
  "/resources": "object",
  "/search": { digest: "string", hits: [{ kind: "string", snippet: "string" }], partial: "boolean", "nextCursor?": "string" },
  "/stages": {
    asOfMs: "integer",
    stages: [{ digest: "string", seq: "integer", status: "string", targetRef: "string", summary: "string", authorKeyIds: ["string"] }],
    "nextAfterSeq?": "integer",
  },
  "/stages/*/gates": { ready: "boolean", gates: ["object"] },
  "/telemetry": "object",
  "/timeline": {
    entries: [{ seq: "integer", digest: "string", kind: "string", durable: "boolean", authorKeyIds: ["string"] }],
    "nextSinceSeq?": "integer",
    "nextBeforeSeq?": "integer",
  },
};

/** Whether the value of a GET route is what the route answers with. */
export function isAnswerTo(path: string, value: unknown): boolean {
  const shape = ROUTES[path.replace(/(?<=^\/(?:artifacts|stages)\/)[^/]+/, "*")];
  return shape === undefined || fits(value, shape);
}
