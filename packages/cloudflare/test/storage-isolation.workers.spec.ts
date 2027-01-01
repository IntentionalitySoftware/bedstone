import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";

// Both tests use the same names, so whichever runs second fails if storage from the first one survives.
describe("per-test storage isolation (test/setup.ts)", () => {
  for (const run of ["first", "second"]) {
    it(`starts with empty Durable Object, R2, and Cache API storage (${run})`, async () => {
      const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("storage-isolation"));
      const cacheKey = "https://bedstone.test/storage-isolation";

      const previous = await runInDurableObject(stub, async (_instance: unknown, state: DurableObjectState) => {
        const value = await state.storage.get("marker");
        await state.storage.put("marker", run);
        return value;
      });
      const object = await env.BEDSTONE_BLOBS.head("storage-isolation");
      const cached = await caches.default.match(cacheKey);
      await cached?.arrayBuffer();

      await env.BEDSTONE_BLOBS.put("storage-isolation", run);
      await caches.default.put(cacheKey, new Response(run, { headers: { "cache-control": "max-age=60" } }));

      expect(previous).toBeUndefined();
      expect(object).toBeNull();
      expect(cached).toBeUndefined();
    });
  }
});
