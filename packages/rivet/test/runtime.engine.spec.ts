import { actor, setup } from "rivetkit";
import { db } from "rivetkit/db";
import { setupTest } from "rivetkit/test";
import { describe, expect, it } from "vitest";
import { waitFor } from "./fixtures.js";

/** The RivetKit behavior this host depends on, checked against the real engine so an upgrade cannot change it silently. */
const probe = actor({
  options: { actionTimeout: 60_000 },
  db: db({
    onMigrate: async (sql) => {
      await sql.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, b BLOB, n INTEGER)");
      await sql.execute("CREATE TABLE IF NOT EXISTS fired (label TEXT, scheduled INTEGER)");
      await sql.execute("CREATE VIRTUAL TABLE IF NOT EXISTS f USING fts5(path UNINDEXED, body)");
    },
  }),
  actions: {
    fts: async (c) => {
      await c.db.execute("INSERT INTO f (path, body) VALUES (?, ?)", "a.md", "hello durable world");
      return c.db.execute("SELECT path, snippet(f, 1, '[', ']', '…', 8) AS s FROM f WHERE f MATCH ?", "durable");
    },
    blob: async (c) => {
      const bytes = new Uint8Array([9, 0, 255, 7]).subarray(1);
      await c.db.execute("INSERT INTO t (id, b) VALUES (1, ?)", bytes);
      await c.db.execute("INSERT INTO t (id, b) VALUES (2, ?)", new Uint8Array(0));
      const rows = (await c.db.execute("SELECT b, typeof(b) AS t FROM t ORDER BY id")) as Array<{ b: Iterable<number>; t: string }>;
      return rows.map((row) => ({ type: row.t, bytes: Array.from(Uint8Array.from(row.b)) }));
    },
    pages: async (c) => {
      const [count] = (await c.db.execute("PRAGMA page_count")) as Array<{ page_count: number }>;
      const [size] = (await c.db.execute("PRAGMA page_size")) as Array<{ page_size: number }>;
      return { count: count!.page_count, size: size!.page_size };
    },
    rollback: async (c) => {
      await c.db
        .transaction(async (tx) => {
          await tx.execute("INSERT INTO t (n) VALUES (1)");
          throw new Error("abort");
        }, { name: "rollback" })
        .catch(() => undefined);
      return ((await c.db.execute("SELECT COUNT(*) AS n FROM t")) as Array<{ n: number }>)[0]!.n;
    },
    serialized: async (c) => {
      let running = 0;
      let overlapped = false;
      await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          c.db.transaction(async (tx) => {
            if (++running > 1) overlapped = true;
            const [row] = (await tx.execute("SELECT COALESCE(MAX(n), 0) AS n FROM t")) as Array<{ n: number }>;
            await new Promise((resolve) => setTimeout(resolve, 2));
            await tx.execute("INSERT INTO t (n) VALUES (?)", row!.n + 1);
            running--;
          }, { name: `serialized-${i}` }),
        ),
      );
      const [row] = (await c.db.execute("SELECT MAX(n) AS n FROM t")) as Array<{ n: number }>;
      return { overlapped, max: row!.n };
    },
    schedule: async (c) => {
      await c.schedule.at(Date.now() + 200, "fire", "kept");
      const cancelled = await c.schedule.at(Date.now() + 200, "fire", "cancelled");
      return { cancelled: await c.schedule.cancel(cancelled), again: await c.schedule.cancel(cancelled) };
    },
    fire: async (c, label: string) => {
      await c.db.execute("INSERT INTO fired VALUES (?, ?)", label, c.scheduledFire === undefined ? 0 : 1);
    },
    fired: (c) => c.db.execute("SELECT label, scheduled FROM fired"),
  },
  onRequest: async (_c, request) => {
    const { pathname, search } = new URL(request.url);
    const body = await request.arrayBuffer();
    return Response.json(
      { method: request.method, target: `${pathname}${search}`, bytes: body.byteLength },
      { status: 201, headers: { etag: '"x"' } },
    );
  },
});

const registry = setup({ use: { probe } });

describe("the RivetKit runtime", () => {
  it("provides the SQLite, scheduling, and HTTP behavior the host is built on", async (t) => {
    const { client } = await setupTest(t, registry);
    const handle = client.probe.getOrCreate([crypto.randomUUID()]);

    expect(await handle.fts()).toEqual([{ path: "a.md", s: "hello [durable] world" }]);
    expect(await handle.rollback()).toBe(0);
    expect(await handle.blob()).toEqual([
      { type: "blob", bytes: [0, 255, 7] },
      { type: "blob", bytes: [] },
    ]);
    const pages = await handle.pages();
    expect(pages.count).toBeGreaterThan(0);
    expect(pages.size).toBe(4096);
    expect(await handle.serialized()).toEqual({ overlapped: false, max: 10 });

    expect(await handle.schedule()).toEqual({ cancelled: true, again: false });
    await handle.fire("direct");
    await waitFor("the scheduled action", async () => (await handle.fired()).length === 2);
    expect(await handle.fired()).toEqual(
      expect.arrayContaining([{ label: "direct", scheduled: 0 }, { label: "kept", scheduled: 1 }]),
    );

    const response = await handle.fetch("/files/a%2Fb?x=1", { method: "PUT", body: new Uint8Array(2 << 20) });
    expect(response.status).toBe(201);
    expect(response.headers.get("etag")).toBe('"x"');
    expect(await response.json()).toEqual({ method: "PUT", target: "/files/a%2Fb?x=1", bytes: 2 << 20 });
  });
});
