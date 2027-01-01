import { createExecutionContext, env, evictDurableObject, listDurableObjectIds } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/worker.js";
import { answerOf, Client, newLog, ORIGIN, token, type Answer, type Loose } from "./host.js";

const byId = (log: Loose, claims: object = {}): Client => new Client(log.repoId, { repoId: log.repoId, ...claims });
const ask = async (path: string, claims: object, settings: object = {}): Promise<Answer> => {
  const request = new Request(ORIGIN + path, { headers: { authorization: `Bearer ${await token(claims)}` } });
  return answerOf(await worker.fetch(request, { ...env, ...settings }, createExecutionContext()));
};

describe("a repository with an alias", () => {
  it("answers to the alias and to its ID, whichever the token and the path name", async () => {
    const log = await newLog();
    const alias = new Client("alias-name");
    await alias.follow(log);
    const state = (await alias.get("/state")).value;
    for (const claims of [{ repoId: log.repoId }, { repoKey: "alias-name" }, { repoKey: "alias-name", repoId: log.repoId }, { repoKey: log.repoId }]) {
      for (const repo of ["alias-name", log.repoId]) {
        expect([claims, repo, (await new Client(repo, claims).get("/state")).value]).toEqual([claims, repo, state]);
      }
      const { value } = await ask("/repos", claims);
      expect(value.repos).toMatchObject([{ repoId: log.repoId, alias: "alias-name", lastSeq: 1 }]);
    }
    // Writes, uploads, and streams take the same way.
    await log.commit({ files: { "a.txt": "a\n" } });
    await byId(log).follow(log, 1);
    expect((await alias.get("/state")).value.refs).toEqual([{ ref: "main", mode: "tree", head: log.heads.main }]);
    expect((await (await byId(log).fetch("/bundle")).text()).endsWith("\n")).toBe(true);
    const other = `bedstone:${"0".repeat(64)}`;
    for (const [repo, claims] of [[other, { repoKey: "alias-name" }], ["alias-name", { repoId: other }], ["another", { repoId: log.repoId }]] as const) {
      expect([repo, (await new Client(repo, claims).get("/state")).code]).toEqual([repo, "Unauthorized"]);
    }
  });

  it("is never created a second time, under any name", async () => {
    const [first, second] = [await newLog({ metadata: { name: "a" } }), await newLog({ metadata: { name: "b" } })];
    await new Client("first").follow(first);
    await new Client("other").uploadAll(first);
    for (const client of [byId(first), new Client("first"), new Client("other")]) {
      const again = await client.submit(first.entries[0]);
      expect([client.repo, again.status, again.code]).toEqual([client.repo, 409, "DuplicateArtifact"]);
    }
    expect((await new Client("other").get("/state")).code).toBe("NotFound");

    await byId(second).follow(second);
    await new Client("late").uploadAll(second);
    expect((await new Client("late").submit(second.entries[0])).code).toBe("DuplicateArtifact");
    expect((await byId(second).get("/state")).code).toBe("ok");
  });

  it("is created once when several names are tried at the same time", async () => {
    for (let round = 0; round < 5; round++) {
      const log = await newLog({ metadata: { round: String(round) } });
      const clients = [new Client(`race-a${round}`), new Client(`race-b${round}`), new Client(`race-c${round}`), byId(log)];
      for (const client of clients) await client.uploadAll(log);
      const codes = (await Promise.all(clients.map((client) => client.submit(log.entries[0])))).map(({ code }) => code);
      expect(codes.filter((code) => code === "ok").length).toBeLessThanOrEqual(1);
      for (const code of codes) expect(["ok", "DuplicateArtifact", "RateLimited"]).toContain(code);
      // A client that was told to wait tries again, and then exactly one name holds the repository.
      for (const client of clients) if (!codes.includes("ok")) codes.push((await client.submit(log.entries[0])).code);
      const held = await Promise.all(clients.slice(0, 3).map(async (client) => (await client.get("/state")).code));
      expect(held.filter((code) => code === "ok").length).toBeLessThanOrEqual(1);
      expect((await byId(log).get("/state")).code).toBe("ok");
    }
  });

  it("leaves the ID free when the alias could not create it", async () => {
    const log = await newLog();
    const failed = new Client("failed");
    await failed.uploadAll(log);
    await failed.setLimits({ operatingStorageBudgetBytes: 1 });
    expect((await failed.submit(log.entries[0])).code).toBe("CapacityExceeded");
    expect((await byId(log).get("/state")).code).toBe("NotFound");
    await byId(log).follow(log);
    await failed.setLimits({ operatingStorageBudgetBytes: 8_000_000_000 });
    expect((await failed.submit(log.entries[0])).code).toBe("DuplicateArtifact");
  });

  it("stays erased under both names", async () => {
    const log = await newLog();
    const alias = new Client("erased");
    await alias.follow(log);
    expect((await byId(log, { scopes: ["admin"] }).post("/erase", { repoId: log.repoId })).code).toBe("ok");
    for (const client of [alias, byId(log)]) {
      expect((await client.get("/state")).code).toBe("RepositoryErased");
      expect((await client.submit(log.entries[0])).code).toBe("RepositoryErased");
    }
    await new Client("revived").uploadAll(log);
    expect((await new Client("revived").submit(log.entries[0])).code).toBe("RepositoryErased");
  });

  it("finds its alias again after the object named by the ID was evicted", async () => {
    const log = await newLog();
    await new Client("kept").follow(log);
    await evictDurableObject(byId(log).stub);
    expect((await byId(log).get("/state")).code).toBe("ok");
  });
});

describe("an inception", () => {
  it("is refused to a token for another repository, and creates nothing", async () => {
    const log = await newLog();
    const other = `bedstone:${"0".repeat(64)}`;
    const client = new Client("bound", { repoKey: "bound", repoId: other });
    await client.uploadAll(log);
    const refused = await client.submit(log.entries[0]);
    expect([refused.status, refused.code]).toEqual([401, "Unauthorized"]);
    expect((await new Client("bound").get("/state")).code).toBe("NotFound");
    expect((await byId(log).get("/state")).code).toBe("NotFound");
    expect((await new Client("bound", { repoKey: "bound", repoId: log.repoId }).submit(log.entries[0])).code).toBe("ok");
  });

  it("may be addressed by the ID that it creates, and by no other", async () => {
    const [log, other] = [await newLog({ metadata: { name: "a" } }), await newLog({ metadata: { name: "b" } })];
    const claims = { repoKey: "addressed" };
    await new Client("addressed").uploadAll(log);
    expect((await new Client(other.repoId, claims).submit(log.entries[0])).code).toBe("DigestMismatch");
    expect((await new Client(log.repoId, claims).submit(log.entries[0])).code).toBe("ok");
    expect((await new Client("addressed").get("/state")).code).toBe("ok");
  });

  it("whose blobs were never uploaded is BlobUnavailable, as the first request ever", async () => {
    const log = await newLog({ files: { "a.txt": "a\n" } });
    for (const client of [new Client("fresh-no-blob"), byId(log)]) {
      const refused = await client.submit(log.entries[0]);
      expect([refused.status, refused.code, refused.error.sha256]).toEqual([424, "BlobUnavailable", [...log.blobs.keys()][0]]);
      expect((await client.get("/state")).code).toBe("NotFound");
    }
    await new Client("fresh-no-blob").follow(log);
  });
});

describe("a request", () => {
  it("opens only the Durable Object that its token names, and is rate limited under that name", async () => {
    const repoId = `bedstone:${"1".repeat(64)}`;
    const keys: string[] = [];
    const settings = { BEDSTONE_RATE_LIMITER: { limit: async ({ key }: { key: string }) => (keys.push(key), { success: true }) } };
    const before = (await listDurableObjectIds(env.BEDSTONE_DO)).length;
    for (let i = 0; i < 5; i++) expect((await ask(`/repos/victim-${i}/state`, { repoId }, settings)).code).toBe("Unauthorized");
    expect((await listDurableObjectIds(env.BEDSTONE_DO)).length - before).toBe(1);
    expect(new Set(keys)).toEqual(new Set([repoId]));
  });

  it("gets a typed error when the host fails in a way nobody expected", async () => {
    const client = new Client("broken");
    await client.follow(await newLog());
    await client.inside((host) => void (host.telemetry.count = () => { throw new TypeError("secret detail"); }));
    const answer = await client.get("/state");
    expect([answer.status, answer.code]).toEqual([500, "CorruptProjection"]);
    expect(JSON.stringify(answer.error)).not.toContain("secret");
    const outside = await ask("/repos/broken/state", { repoKey: "broken" }, { BEDSTONE_DO: { idFromName: () => { throw new Error("secret detail"); } } });
    expect([outside.status, outside.code]).toEqual([500, "CorruptProjection"]);
  });

  it("cannot speak for the host", async () => {
    const log = await newLog();
    const client = new Client("private");
    await client.follow(log);
    for (const [name, value] of [["x-bedstone-claim", "thief"], ["x-bedstone-holds", log.repoId], ["x-bedstone-address", "other"], ["x-bedstone-summary", "1"]]) {
      expect((await client.get("/refs", { [name!]: value! })).value.refs).toHaveLength(1);
    }
    expect((await byId(log).get("/state")).code).toBe("ok");
  });
});
