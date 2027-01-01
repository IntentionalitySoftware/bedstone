import { env, SELF } from "cloudflare:test";
import { expect, it } from "vitest";
import type { Artifact } from "@bedstone/core";
import { answerOf, core, Client, ORIGIN } from "../host.js";
// The kit cannot sign with ML-DSA-65 here, so the artifacts come from the conformance suite.
import mlDsaLog from "../../../../conformance/v0.3/fixtures/checkpoint-hybrid-signers.ndjson?raw";
import classicalLog from "../../../../conformance/v0.3/fixtures/base.ndjson?raw";
import vector from "../../../../conformance/v0.3/keys/known-answers.json?raw";

async function open(name: string, bundle: string): Promise<{ client: Client; artifacts: readonly Artifact[] }> {
  const { artifacts, blobs, header } = (await core.decodeBundle(bundle).then((decoded) => (decoded.ok ? decoded.value : undefined)))!;
  const client = new Client(name);
  for (const { sha256 } of artifacts.flatMap(({ artifact }) => core.namedBlobs(artifact))) {
    const bytes = await blobs.get(sha256);
    if (bytes) expect((await client.put(bytes)).code).toBe("ok");
  }
  expect(header.repoId).toMatch(/^bedstone:/);
  return { client, artifacts: artifacts.map(({ artifact }) => artifact) };
}

it("reports ML-DSA-65 as unsupported without throwing", async () => {
  const keyTypes = { "ml-dsa-65": false, "ecdsa-p384": true, "ecdsa-p256": true, ed25519: true, "webauthn-es256": true };
  expect(await core.detectKeyTypeSupport()).toEqual(keyTypes);
  expect((await answerOf(await SELF.fetch(`${ORIGIN}/health`))).value.crypto).toEqual({ keyTypes });
});

it("refuses a policy that needs ML-DSA-65 with UnsupportedAlgorithm, and writes nothing", async () => {
  const { client, artifacts } = await open("ml-dsa", mlDsaLog);
  const refused = await client.submit({ artifact: artifacts[0]! });
  expect([refused.status, refused.code, refused.error.keyType]).toEqual([501, "UnsupportedAlgorithm", "ml-dsa-65"]);
  expect((await client.get("/state")).code).toBe("NotFound");
});

it("does not call a valid ML-DSA-65 signature wrong", async () => {
  const { publicKey, signature, message } = JSON.parse(vector).mldsa65.find(
    (answer: { variant: string; valid: boolean; context: string }) => answer.variant === "pure" && answer.valid && !answer.context,
  );
  const verified = await core.verifySignature({
    keyType: "ml-dsa-65",
    publicKey,
    signature,
    message: new Uint8Array(atob(message.replaceAll("-", "+").replaceAll("_", "/")).split("").map((char) => char.charCodeAt(0))),
  });
  expect(verified).toMatchObject({ ok: false, error: { code: "UnsupportedAlgorithm", keyType: "ml-dsa-65", operation: "verify" } });
});

it("still serves a repository that uses only classical keys", async () => {
  const { client, artifacts } = await open("classical", classicalLog);
  for (const artifact of artifacts) expect((await client.submit({ artifact })).code).toBe("ok");
  expect(env.BEDSTONE_TOKEN_HMAC_SECRET).toBeDefined();
});
