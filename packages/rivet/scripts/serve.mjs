/** Serves repositories from a local Rivet engine, as the README describes. Build the package first. */
import { mkdtempSync } from "node:fs";
import { rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { setup } from "rivetkit";
import { setupTest } from "rivetkit/test";
import { createBedstoneActor, MemoryBlobStore } from "../dist/index.js";
import { createToken } from "../dist/tokens.js";

async function listen(port) {
  const server = createServer();
  const free = await new Promise((resolve) => server.once("error", () => resolve(false)).listen(port, "127.0.0.1", () => resolve(true)));
  return free ? { port: server.address().port, close: () => new Promise((closed) => server.close(closed)) } : undefined;
}

/** The engine listens on the port it is given and on the one after it. */
async function findEnginePort() {
  for (;;) {
    const first = await listen(0);
    const second = first.port < 65_535 ? await listen(first.port + 1) : undefined;
    await first.close();
    await second?.close();
    if (second) return first.port;
  }
}

export async function serve(hmacSecret) {
  const storage = mkdtempSync(join(tmpdir(), "bedstone-rivet-serve-"));
  process.env.RIVET_RUN_ENGINE_PORT = String(await findEnginePort());
  process.env.RIVETKIT_STORAGE_PATH = storage;
  process.env.RIVET_RUN_SERVICES = "0";
  const registry = setup({ use: { bedstone: createBedstoneActor({ tokens: { hmacSecret }, blobStore: new MemoryBlobStore() }) } });
  const finished = [];
  const { client } = await setupTest({ onTestFinished: (work) => finished.push(work) }, registry);

  async function answer(incoming, outgoing) {
    const [, repo, path] = /^\/repos\/([^/?]+)(\/.*)$/.exec(incoming.url) ?? [];
    if (!repo) return outgoing.writeHead(404).end();
    const { authorization } = incoming.headers;
    const body = incoming.method === "GET" ? undefined : new Uint8Array(await new Response(Readable.toWeb(incoming)).arrayBuffer());
    const response = await client.bedstone.get([decodeURIComponent(repo)]).fetch(path, {
      method: incoming.method,
      headers: authorization ? { authorization } : {},
      body,
    });
    outgoing.writeHead(response.status, Object.fromEntries(response.headers));
    outgoing.end(new Uint8Array(await response.arrayBuffer()));
  }
  const server = createServer((incoming, outgoing) => {
    answer(incoming, outgoing).catch((cause) => {
      console.error(cause);
      outgoing.destroy();
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    origin: `http://127.0.0.1:${server.address().port}`,
    async token(repoKey, scopes) {
      const token = await createToken({ repoKey, subject: "parity", scopes, issuedAt: Date.now() - 1000 }, { hmacSecret });
      if (!token.ok) throw new Error(token.error.message);
      return token.value;
    },
    /** The README has the backend create the actor. */
    create: (repoKey) => client.bedstone.getOrCreate([repoKey]).getHealth(),
    actions: (repoKey, token) => client.bedstone.get([repoKey], { params: { token } }),
    async close() {
      await new Promise((closed) => (server.close(closed), server.closeAllConnections()));
      for (const work of finished) await work();
      await registry.shutdown();
      await rm(storage, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    },
  };
}
