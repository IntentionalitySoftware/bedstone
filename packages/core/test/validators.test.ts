import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ARTIFACT_KINDS,
  BEDSTONE_ERROR_CODES,
  ROLES,
  parseStrictCanonicalJson,
  validateFileTree,
  validateUnsignedArtifact,
} from "../src/index.js";

const DUMMY_SHA = "a".repeat(64);
const DUMMY_REPO = `bedstone:${DUMMY_SHA}`;
const DUMMY_ED_PUB = "A".repeat(43); // 32 zero bytes in base64url

describe("Handwritten strict manifest validators & tools.json", () => {
  it("validates all 9 artifact kinds strictly", () => {
    const policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: DUMMY_ED_PUB,
          roles: ["promoter"],
        },
      },
      promotionQuorum: { k: 1 },
    };

    const manifests = [
      {
        format: 1,
        kind: "inception",
        parents: [],
        created_at: 1000,
        rp_id: "bedstone.dev",
        policy,
      },
      {
        format: 1,
        kind: "policy",
        bedstone_id: DUMMY_REPO,
        ref: "main",
        parents: [DUMMY_SHA],
        created_at: 2000,
        policy,
      },
      {
        format: 1,
        kind: "commit",
        bedstone_id: DUMMY_REPO,
        ref: "main",
        parents: [DUMMY_SHA],
        created_at: 3000,
        tree: { "spec.md": { sha256: DUMMY_SHA, size: 10, mode: "100644" } },
        tree_digest: DUMMY_SHA,
        message: "init",
      },
      {
        format: 1,
        kind: "stage",
        bedstone_id: DUMMY_REPO,
        stage_id: "s-1",
        base_commit: DUMMY_SHA,
        parents: [DUMMY_SHA],
        created_at: 4000,
        tree: {},
        tree_digest: DUMMY_SHA,
        summary: "proposal",
        ttl_ms: 60_000,
      },
      {
        format: 1,
        kind: "promote",
        bedstone_id: DUMMY_REPO,
        ref: "main",
        parents: [DUMMY_SHA],
        created_at: 5000,
        stage_digest: DUMMY_SHA,
        tree_digest: DUMMY_SHA,
      },
      {
        format: 1,
        kind: "ticket_delta",
        bedstone_id: DUMMY_REPO,
        parents: [DUMMY_SHA],
        created_at: 6000,
        ticket_id: "T-1",
        status: "open",
        comment: "review needed",
      },
      {
        format: 1,
        kind: "note",
        bedstone_id: DUMMY_REPO,
        parents: [DUMMY_SHA],
        created_at: 7000,
        body: "Design decision note",
      },
      {
        format: 1,
        kind: "alert",
        bedstone_id: DUMMY_REPO,
        parents: [DUMMY_SHA],
        created_at: 8000,
        severity: "high",
        code: "POLICY_DRIFT",
        message: "Detected drift",
        target_digests: [DUMMY_SHA],
      },
      {
        format: 1,
        kind: "approval",
        bedstone_id: DUMMY_REPO,
        parents: [DUMMY_SHA],
        created_at: 9000,
        target_digest: DUMMY_SHA,
        decision: "approved",
        scope: "cut",
      },
    ];

    expect(manifests.map((m) => m.kind)).toEqual([...ARTIFACT_KINDS]);
    for (const m of manifests) {
      const res = validateUnsignedArtifact(m);
      expect(res.ok).toBe(true);
    }
  });

  it("rejects unknown fields, path traversal, invalid formats, and empty ticket_delta", () => {
    const smuggled = validateUnsignedArtifact({
      format: 1,
      kind: "note",
      bedstone_id: DUMMY_REPO,
      parents: [DUMMY_SHA],
      created_at: 1000,
      body: "ok",
      extra_field: "attack",
    });
    expect(smuggled.ok).toBe(false);
    if (!smuggled.ok) expect(smuggled.error.code).toBe("InvalidManifest");

    for (const badPath of ["../secret", "/etc/passwd", "a//b", "a/./b", "a\\b", "dir/"]) {
      const res = validateFileTree({
        [badPath]: { sha256: DUMMY_SHA, size: 1, mode: "100644" },
      });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("InvalidManifest");
    }

    const emptyDelta = validateUnsignedArtifact({
      format: 1,
      kind: "ticket_delta",
      bedstone_id: DUMMY_REPO,
      parents: [DUMMY_SHA],
      created_at: 1000,
      ticket_id: "T-empty",
    });
    expect(emptyDelta.ok).toBe(false);
    if (!emptyDelta.ok) expect(emptyDelta.error.code).toBe("InvalidManifest");
  });

  it("parseStrictCanonicalJson rejects tampered key order or whitespace with DigestMismatch", () => {
    expect(parseStrictCanonicalJson('{"a":1,"b":2}').ok).toBe(true);

    const wrongOrder = parseStrictCanonicalJson('{"b":2,"a":1}');
    expect(wrongOrder.ok).toBe(false);
    if (!wrongOrder.ok) expect(wrongOrder.error.code).toBe("DigestMismatch");

    const extraSpace = parseStrictCanonicalJson('{"a": 1, "b": 2}');
    expect(extraSpace.ok).toBe(false);
    if (!extraSpace.ok) expect(extraSpace.error.code).toBe("DigestMismatch");
  });

  it("exports a valid declarative JSON Schema tool catalog at tools.json", () => {
    const toolsPath = resolve(process.cwd(), "packages/core/tools.json");
    const catalog = JSON.parse(readFileSync(toolsPath, "utf8")) as {
      $schema: string;
      $defs: {
        ArtifactKind: { enum: string[] };
        Role: { enum: string[] };
        BedstoneErrorCode: { enum: string[] };
      };
      tools: Array<{ name: string; description: string; inputSchema: object }>;
    };

    expect(catalog.$schema).toContain("json-schema.org/draft/2020-12");
    expect(catalog.$defs.ArtifactKind.enum).toEqual([...ARTIFACT_KINDS]);
    expect(catalog.$defs.Role.enum).toEqual([...ROLES]);
    expect(catalog.$defs.BedstoneErrorCode.enum).toEqual([...BEDSTONE_ERROR_CODES]);
    expect(catalog.tools.length).toBeGreaterThanOrEqual(9);
    for (const tool of catalog.tools) {
      expect(tool.name.startsWith("bedstone_")).toBe(true);
      expect(tool.description.length).toBeGreaterThan(5);
      expect(tool.inputSchema).toBeTruthy();
    }
  });
});
