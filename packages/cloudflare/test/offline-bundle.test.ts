import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@bedstone/core";
import { expect, it } from "vitest";
import { unstable_startWorker } from "wrangler";
import { issueTokenHs256, verifyToken } from "../src/tokens.js";
// @ts-expect-error The kit is plain JavaScript, shared with the conformance suite of core.
import { createKit } from "../../core/scripts/kit.mjs";

const SECRET = "bedstone-test-hmac-secret-key-for-v0.3";
const CONFIG = resolve(dirname(fileURLToPath(import.meta.url)), "../wrangler.toml");
const kit = createKit(core);

it("verifies in Node, offline, a bundle that a Worker exported over HTTP", async () => {
  const worker = await unstable_startWorker({
    config: CONFIG,
    dev: { server: { hostname: "127.0.0.1", port: 0 }, persist: false, inspector: false, logLevel: "error" },
    bindings: { BEDSTONE_TOKEN_HMAC_SECRET: { type: "plain_text", value: SECRET } },
  });
  try {
    const now = Date.now();
    const log = await kit.start(
      { keys: { founder: { profile: "ecdsa-p384+ml-dsa-65", roles: ["promoter", "steward"] }, builder: { profile: "ml-dsa-65", roles: ["stage"] } } },
      { at: now - 3_600_000 },
    );
    await log.promote(await log.stage({ files: { "big.bin": "b".repeat(300_000), "small.txt": "s" } }));
    const claims = { repoKey: "http", subject: "test", scopes: ["read", "stage", "promote"] as const, issuedAt: now - 1_000, expiresAt: now + 600_000 };
    const headers = { authorization: `Bearer ${await issueTokenHs256(claims, SECRET)}` };
    const url = await worker.url;
    const send = async (path: string, init: RequestInit = {}): Promise<Response> => {
      const response = await fetch(new URL(`/repos/http${path}`, url), { ...init, headers });
      expect(response.status, path).toBe(200);
      return response;
    };
    for (const body of log.blobs.values()) await send("/blobs", { method: "PUT", body });
    for (const { artifact } of log.entries) {
      await send(artifact.kind === "inception" ? "/inception" : "/artifacts", { method: "POST", body: kit.jcs(artifact) });
    }
    const bundle = new Uint8Array(await (await send("/bundle")).arrayBuffer());
    const verified = await core.verifyBundle(bundle, { expectedId: log.repoId, verifyBlobs: true });
    expect(verified.ok && verified.value.result).toMatchObject({ artifactCount: 3, blobCount: 3, toSeq: 3 });
    expect(verified.ok && verified.value.result.fingerprint).toEqual(core.computeStateFingerprint(await kit.stateOf(log)));
    const { value } = (await (await send("/fingerprint")).json()) as { value: { fingerprint: object } };
    expect(verified.ok && verified.value.result.fingerprint).toEqual(value.fingerprint);
  } finally {
    await worker.dispose();
  }
}, 60_000);

it("issues and checks tokens in Node", async () => {
  const claims = { repoKey: "r", subject: "x", scopes: ["read"] as const, issuedAt: 1_000, expiresAt: 1_250 };
  const held = await issueTokenHs256(claims, SECRET);
  expect(await verifyToken(held, { hmacSecret: SECRET }, 1_249)).toEqual({ ok: true, value: claims });
  for (const at of [999, 1_250]) expect((await verifyToken(held, { hmacSecret: SECRET }, at)).ok).toBe(false);
  await expect(issueTokenHs256(claims, "short")).rejects.toThrow("32 bytes");
  await expect(issueTokenHs256({ ...claims, scopes: [] }, SECRET)).rejects.toThrow("scopes");
});
