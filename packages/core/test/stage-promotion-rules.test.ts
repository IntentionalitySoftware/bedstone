import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  createFixedClock,
  decodeBundle,
  validatePolicy,
  verifyRepository,
  type BedstoneError,
} from "../src/index.js";

const T0 = 1798646600000;
const FIXTURES = resolve(process.cwd(), "conformance/v0.2/fixtures");

async function verifyFixture(name: string, liveAtMs?: number): Promise<BedstoneError | undefined> {
  const decoded = await decodeBundle(readFileSync(resolve(FIXTURES, `${name}.ndjson`), "utf8"));
  if (!decoded.ok) return decoded.error;
  const verified = await verifyRepository(
    {
      expectedBedstoneId: decoded.value.bedstoneId,
      artifacts: decoded.value.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
    },
    {
      mode: liveAtMs === undefined ? "offline" : "live",
      verifyBlobs: true,
      ports: {
        blobs: decoded.value.blobStore,
        ...(liveAtMs === undefined ? {} : { clock: createFixedClock(liveAtMs) }),
      },
    },
  );
  return verified.ok ? undefined : verified.error;
}

describe("stage expiry, single-use promotion, and ungated rejection", () => {
  it.each([
    ["promote-before-expiry", undefined],
    ["restaged-promotions", undefined],
    ["promote-ignored-rejections", undefined],
    ["neg-promote-at-expiry", { code: "BindingMismatch", field: "signed_at" }],
    ["neg-promote-twice-other-ref", { code: "BindingMismatch", field: "stage_digest" }],
    ["neg-promote-twice-merge", { code: "BindingMismatch", field: "stage_digest" }],
    ["neg-promote-rejected-stage", { code: "QuorumNotMet", reason: "active_rejection" }],
  ] as const)("%s has the same result offline and live, however late it is replayed", async (name, expected) => {
    for (const liveAtMs of [undefined, T0 + 61_000, T0 + 86_400_000]) {
      const error = await verifyFixture(name, liveAtMs);
      if (expected === undefined) expect(error).toBeUndefined();
      else expect(error).toMatchObject(expected);
    }
  });
});

describe("Policy.kindRoles", () => {
  const withKind = (kind: string) =>
    validatePolicy({
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
          roles: ["promoter"],
        },
      },
      promotionQuorum: { k: 1 },
      kindRoles: { [kind]: ["promoter"] },
    });

  it.each(["stage", "ticket_delta", "note", "alert", "approval"])("accepts %s", (kind) => {
    expect(withKind(kind).ok).toBe(true);
  });

  it.each(["inception", "policy", "promote", "commit", "unknown"])("rejects %s", (kind) => {
    const parsed = withKind(kind);
    expect(parsed.ok ? undefined : parsed.error).toMatchObject({
      code: "InvalidManifest",
      path: `$.policy.kindRoles["${kind}"]`,
    });
  });
});
