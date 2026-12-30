import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ARTIFACT_KINDS,
  BEDSTONE_ERROR_CODES,
  ROLES,
  isProtectedRef,
  isValidOriginForRpId,
  parseStrictCanonicalJson,
  validateFileTree,
  validatePolicy,
  validateUnsignedArtifact,
  type Policy,
} from "../src/index.js";

const DUMMY_SHA = "a".repeat(64);
const DUMMY_REPO = `bedstone:${DUMMY_SHA}`;
// RFC 8032 §7.1 Test 1 & Test 2 valid prime-order Ed25519 public keys
const DUMMY_ED_PUB = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const DUMMY_EC_JWK = {
  kty: "EC",
  crv: "P-256",
  x: "A".repeat(43),
  y: "A".repeat(43),
} as const;
const DUMMY_ED_JWK = {
  kty: "OKP",
  crv: "Ed25519",
  x: "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw",
} as const;

describe("Handwritten strict manifest validators & tools.json", () => {
  it("validates all 9 artifact kinds strictly (signed_at, allowed_origins, policy_ref, JWK keys)", () => {
    const policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "webauthn-es256",
          public_key: DUMMY_EC_JWK,
          roles: ["promoter"],
        },
        agent: {
          id: "agent",
          algorithm: "ed25519",
          public_key: DUMMY_ED_JWK,
          roles: ["stage", "contributor"],
        },
        legacy: {
          id: "legacy",
          algorithm: "ed25519",
          public_key: DUMMY_ED_PUB,
          roles: ["observer"],
        },
      },
      promotionQuorum: { k: 1 },
    };

    const manifests = [
      {
        format: 1,
        kind: "inception",
        signed_at: 1000,
        rp_id: "bedstone.dev",
        allowed_origins: ["https://bedstone.dev", "https://app.bedstone.dev"],
        policy,
      },
      {
        format: 1,
        kind: "policy",
        bedstone_id: DUMMY_REPO,
        ref: "main",
        parents: [DUMMY_SHA],
        policy_ref: DUMMY_SHA,
        signed_at: 2000,
        policy,
      },
      {
        format: 1,
        kind: "commit",
        bedstone_id: DUMMY_REPO,
        ref: "main",
        parents: [DUMMY_SHA],
        signed_at: 3000,
        tree: { "spec.md": { sha256: DUMMY_SHA, size: 10, mode: "100644" } },
        tree_digest: DUMMY_SHA,
        message: "init",
      },
      {
        format: 1,
        kind: "stage",
        bedstone_id: DUMMY_REPO,
        policy_ref: DUMMY_SHA,
        stage_id: "s-1",
        base_commit: DUMMY_SHA,
        parents: [DUMMY_SHA],
        signed_at: 4000,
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
        policy_ref: DUMMY_SHA,
        signed_at: 5000,
        stage_digest: DUMMY_SHA,
        tree_digest: DUMMY_SHA,
      },
      {
        format: 1,
        kind: "ticket_delta",
        bedstone_id: DUMMY_REPO,
        policy_ref: DUMMY_SHA,
        parents: [DUMMY_SHA],
        signed_at: 6000,
        ticket_id: "T-1",
        status: "open",
        comment: "review needed",
      },
      {
        format: 1,
        kind: "note",
        bedstone_id: DUMMY_REPO,
        policy_ref: DUMMY_SHA,
        parents: [DUMMY_SHA],
        signed_at: 7000,
        body: "Design decision note",
      },
      {
        format: 1,
        kind: "alert",
        bedstone_id: DUMMY_REPO,
        policy_ref: DUMMY_SHA,
        parents: [DUMMY_SHA],
        signed_at: 8000,
        severity: "high",
        code: "POLICY_DRIFT",
        message: "Detected drift",
        target_digests: [DUMMY_SHA],
      },
      {
        format: 1,
        kind: "approval",
        bedstone_id: DUMMY_REPO,
        policy_ref: DUMMY_SHA,
        parents: [DUMMY_SHA],
        signed_at: 9000,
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

  it("strictly enforces inception omitting bedstone_id & parents, valid allowed_origins, mandatory policy_ref, and JWK key validation", () => {
    const basePolicy = {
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

    // inception with bedstone_id -> InvalidManifest
    const withId = validateUnsignedArtifact({
      format: 1,
      kind: "inception",
      bedstone_id: DUMMY_REPO,
      signed_at: 1000,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: basePolicy,
    });
    expect(withId.ok).toBe(false);
    if (!withId.ok) expect(withId.error.code).toBe("InvalidManifest");

    // inception with parents -> InvalidManifest
    const withParents = validateUnsignedArtifact({
      format: 1,
      kind: "inception",
      parents: [],
      signed_at: 1000,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: basePolicy,
    });
    expect(withParents.ok).toBe(false);
    if (!withParents.ok) expect(withParents.error.code).toBe("InvalidManifest");

    // inception missing or empty allowed_origins -> InvalidManifest
    for (const badOrigins of [undefined, [], ["https://evil.example"], ["http://bedstone.dev"], ["https://bedstone.dev/"], ["https://bedstone.dev", "https://bedstone.dev"]]) {
      const res = validateUnsignedArtifact({
        format: 1,
        kind: "inception",
        signed_at: 1000,
        rp_id: "bedstone.dev",
        ...(badOrigins !== undefined ? { allowed_origins: badOrigins } : {}),
        policy: basePolicy,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("InvalidManifest");
    }

    // localhost http origin allowed for rp_id=localhost
    expect(isValidOriginForRpId("http://localhost:3000", "localhost")).toBe(true);
    expect(isValidOriginForRpId("https://app.bedstone.dev", "bedstone.dev")).toBe(true);
    expect(isValidOriginForRpId("https://evil-bedstone.dev", "bedstone.dev")).toBe(false);

    // non-branch artifact missing policy_ref -> InvalidManifest
    for (const missingPolicyRef of [
      { format: 1, kind: "stage", bedstone_id: DUMMY_REPO, stage_id: "s1", base_commit: DUMMY_SHA, parents: [DUMMY_SHA], signed_at: 2000, tree: {}, tree_digest: DUMMY_SHA, summary: "x" },
      { format: 1, kind: "ticket_delta", bedstone_id: DUMMY_REPO, parents: [DUMMY_SHA], signed_at: 2000, ticket_id: "T-1", status: "open" },
      { format: 1, kind: "note", bedstone_id: DUMMY_REPO, parents: [DUMMY_SHA], signed_at: 2000, body: "hi" },
      { format: 1, kind: "alert", bedstone_id: DUMMY_REPO, parents: [DUMMY_SHA], signed_at: 2000, severity: "low", code: "C", message: "m", target_digests: [DUMMY_SHA] },
      { format: 1, kind: "approval", bedstone_id: DUMMY_REPO, parents: [DUMMY_SHA], signed_at: 2000, target_digest: DUMMY_SHA, decision: "approved" },
    ]) {
      const r = validateUnsignedArtifact(missingPolicyRef);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.code).toBe("InvalidManifest");
    }

    // JWK containing private key field "d" or wrong algorithm -> InvalidManifest
    const privJwk = validatePolicy({
      signers: {
        bad: {
          id: "bad",
          algorithm: "webauthn-es256",
          public_key: { ...DUMMY_EC_JWK, d: "A".repeat(43) },
          roles: ["promoter"],
        },
      },
      promotionQuorum: { k: 1 },
    });
    expect(privJwk.ok).toBe(false);
    if (!privJwk.ok) expect(privJwk.error.code).toBe("InvalidManifest");

    const mismatchedJwk = validatePolicy({
      signers: {
        bad: {
          id: "bad",
          algorithm: "ed25519",
          public_key: DUMMY_EC_JWK,
          roles: ["stage"],
        },
      },
      promotionQuorum: { k: 1 },
    });
    expect(mismatchedJwk.ok).toBe(false);
    if (!mismatchedJwk.ok) expect(mismatchedJwk.error.code).toBe("InvalidManifest");
  });

  it("rejects unknown fields, legacy created_at, path traversal, invalid formats, and empty ticket_delta", () => {
    const smuggled = validateUnsignedArtifact({
      format: 1,
      kind: "note",
      bedstone_id: DUMMY_REPO,
      policy_ref: DUMMY_SHA,
      parents: [DUMMY_SHA],
      signed_at: 1000,
      body: "ok",
      extra_field: "attack",
    });
    expect(smuggled.ok).toBe(false);
    if (!smuggled.ok) expect(smuggled.error.code).toBe("InvalidManifest");

    const legacyCreatedAt = validateUnsignedArtifact({
      format: 1,
      kind: "note",
      bedstone_id: DUMMY_REPO,
      policy_ref: DUMMY_SHA,
      parents: [DUMMY_SHA],
      created_at: 1000,
      body: "legacy",
    });
    expect(legacyCreatedAt.ok).toBe(false);
    if (!legacyCreatedAt.ok) expect(legacyCreatedAt.error.code).toBe("InvalidManifest");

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
      policy_ref: DUMMY_SHA,
      parents: [DUMMY_SHA],
      signed_at: 1000,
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

  it("exports a valid declarative JSON Schema tool catalog at tools.json aligned with all 5 protocol updates", () => {
    const toolsPath = resolve(process.cwd(), "packages/core/tools.json");
    const catalog = JSON.parse(readFileSync(toolsPath, "utf8")) as {
      $schema: string;
      $defs: {
        ArtifactKind: { enum: string[] };
        Role: { enum: string[] };
        BedstoneErrorCode: { enum: string[] };
        Ed25519PublicKeyJwk: object;
        EcdsaP256PublicKeyJwk: object;
        SignerPublicKey: object;
        InceptionManifest: { required: string[]; properties: Record<string, unknown> };
      };
      tools: Array<{
        name: string;
        description: string;
        inputSchema: { required?: string[]; properties?: Record<string, unknown> };
      }>;
    };

    expect(catalog.$schema).toContain("json-schema.org/draft/2020-12");
    expect(catalog.$defs.ArtifactKind.enum).toEqual([...ARTIFACT_KINDS]);
    expect(catalog.$defs.Role.enum).toEqual([...ROLES]);
    expect(catalog.$defs.BedstoneErrorCode.enum).toEqual([...BEDSTONE_ERROR_CODES]);
    expect(catalog.$defs.Ed25519PublicKeyJwk).toBeTruthy();
    expect(catalog.$defs.EcdsaP256PublicKeyJwk).toBeTruthy();
    expect(catalog.$defs.SignerPublicKey).toBeTruthy();
    expect(catalog.$defs.InceptionManifest.required).toContain("allowed_origins");
    expect(catalog.$defs.InceptionManifest.required).toContain("signed_at");
    expect(catalog.$defs.InceptionManifest.properties["bedstone_id"]).toBeUndefined();
    expect(catalog.$defs.InceptionManifest.properties["parents"]).toBeUndefined();

    const byName = new Map(catalog.tools.map((t) => [t.name, t]));
    expect(byName.get("bedstone_init_repository")?.inputSchema.required).toContain("allowed_origins");
    expect(byName.get("bedstone_stage_proposal")?.inputSchema.required).toContain("policy_ref");
    expect(byName.get("bedstone_stage_proposal")?.inputSchema.required).toContain("signed_at");
    expect(byName.get("bedstone_append_ticket_delta")?.inputSchema.required).toContain("policy_ref");
    expect(byName.get("bedstone_append_note")?.inputSchema.required).toContain("policy_ref");
    expect(byName.get("bedstone_append_alert")?.inputSchema.required).toContain("policy_ref");
    expect(byName.get("bedstone_append_approval")?.inputSchema.required).toContain("policy_ref");
    expect(byName.get("bedstone_verify_artifact")?.inputSchema.properties?.["mode"]).toBeTruthy();
    expect(byName.get("bedstone_verify_artifact")?.inputSchema.properties?.["requireActivePolicyHead"]).toBeTruthy();

    const expectedManifestDefs = [
      "InceptionManifest",
      "PolicyManifest",
      "CommitManifest",
      "StageManifest",
      "PromoteManifest",
      "TicketDeltaManifest",
      "NoteManifest",
      "AlertManifest",
      "ApprovalManifest",
    ] as const;
    const allDefs = catalog.$defs as Record<string, { required?: string[]; oneOf?: Array<{ $ref?: string }> }>;
    for (const defName of expectedManifestDefs) {
      expect(allDefs[defName]).toBeTruthy();
      expect(allDefs[defName]?.required).toContain("format");
      expect(allDefs[defName]?.required).toContain("kind");
      expect(allDefs[defName]?.required).toContain("signatures");
    }
    expect(allDefs["SignedArtifact"]?.oneOf?.map((b) => b.$ref)).toEqual(
      expectedManifestDefs.map((d) => `#/$defs/${d}`),
    );

    const commitTool = byName.get("bedstone_commit");
    expect(commitTool).toBeTruthy();
    expect(commitTool?.inputSchema.required).toEqual([
      "bedstone_id",
      "ref",
      "parents",
      "signed_at",
      "tree",
      "tree_digest",
      "message",
    ]);
    expect(commitTool?.inputSchema.properties?.["trailers"]).toBeTruthy();
    expect(commitTool?.inputSchema.properties?.["signatures"]).toBeTruthy();

    expect(allDefs["ApprovalScope"]).toBeTruthy();
    expect(allDefs["ApprovalGate"]).toBeTruthy();
    expect(allDefs["PolicySource"]).toBeTruthy();
    expect(allDefs["StageGateEvaluation"]).toBeTruthy();
    expect(byName.get("bedstone_evaluate_stage_gates")).toBeTruthy();
    expect(byName.get("bedstone_promote_stage")?.inputSchema.properties?.["approval_digests"]).toBeTruthy();
    expect(allDefs["CheckpointPolicy"]).toBeTruthy();
    expect(allDefs["CheckpointUnsigned"]).toBeTruthy();
    expect(allDefs["SignedCheckpoint"]).toBeTruthy();
    expect(allDefs["PinnedCheckpoint"]).toBeTruthy();
    expect(byName.get("bedstone_verify_checkpoint")).toBeTruthy();
    expect(byName.get("bedstone_explain")).toBeTruthy();
    expect(byName.get("bedstone_append_ticket_delta")?.inputSchema.properties?.["prev_ticket_delta"]).toBeTruthy();
    expect(catalog.tools.length).toBe(17);
    for (const tool of catalog.tools) {
      expect(tool.name.startsWith("bedstone_")).toBe(true);
      expect(tool.description.length).toBeGreaterThan(5);
      expect(tool.inputSchema).toBeTruthy();
    }
  });

  it("isProtectedRef preserves intrinsic main/policy protection and honors custom protectedRefs", () => {
    const basePolicy: Policy = {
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

    // Intrinsic refs are protected even when protectedRefs is omitted
    expect(isProtectedRef("main", basePolicy)).toBe(true);
    expect(isProtectedRef("policy", basePolicy)).toBe(true);
    expect(isProtectedRef("release", basePolicy)).toBe(false);
    expect(isProtectedRef("feature/x", basePolicy)).toBe(false);

    // Intrinsic refs remain protected even if a raw Policy object omits them from protectedRefs
    const rawEmptyProtected: Policy = { ...basePolicy, protectedRefs: [] };
    expect(isProtectedRef("main", rawEmptyProtected)).toBe(true);
    expect(isProtectedRef("policy", rawEmptyProtected)).toBe(true);
    expect(isProtectedRef("release", rawEmptyProtected)).toBe(false);

    // Custom protectedRefs extend protection alongside intrinsic refs
    const customProtected: Policy = {
      ...basePolicy,
      protectedRefs: ["main", "policy", "release", "release/v1"],
    };
    expect(isProtectedRef("main", customProtected)).toBe(true);
    expect(isProtectedRef("policy", customProtected)).toBe(true);
    expect(isProtectedRef("release", customProtected)).toBe(true);
    expect(isProtectedRef("release/v1", customProtected)).toBe(true);
    expect(isProtectedRef("feature/x", customProtected)).toBe(false);
    expect(isProtectedRef("toString", customProtected)).toBe(false);
  });
});
