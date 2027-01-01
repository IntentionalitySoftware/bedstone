import { reset } from "cloudflare:test";
import { afterEach } from "vitest";

// The plugin isolates storage per file only. Every suite here was written for storage that is empty at the start of each
// test.
afterEach(async () => {
  await reset();
});
