import { readFile } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
import { bytesToBase64Url, ecdsaP1363ToDer, utf8Encode } from "@bedstone/core";
import { TestHost } from "./support/host.js";
import { Workspace, type Appended } from "./support/workspace.js";

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

describe("offline lifecycle", () => {
  it("runs init, keygen, admit, stage, records, diff, promote, timeline, inspect, export, and verify without a network", async () => {
    await work.write("seed/spec.md", "# Spec v0\n");
    await work.write("seed/policy.txt", "initial policy\n");
    const repo = ["--dir", "repo"];
    const init = await work.json<Appended & { logId: string; key: { keyId: string; profile: string; keyFile: string } }>([
      ...["init", "--rp-id", "bedstone.dev", "--key-id", "founder", "--initial-dir", "seed"],
      ...repo,
    ]);
    expect(init.repoId).toMatch(/^bedstone:[0-9a-f]{64}$/);
    expect(init.repoId).toBe(`bedstone:${init.digest}`);
    expect(init.key).toMatchObject({ keyId: "founder", profile: "ml-dsa-65" });

    const key = await work.json<{ keyId: string; publicKey: string }>(["keygen", "agent-1", ...repo]);
    expect(key.keyId).toBe("agent-1");
    const admitted = await work.json<Appended>([
      ...["policy", "admit", "--key-id", "agent-1", "--roles", "stage,contributor,observer", "--not-before", String(work.now - 1000)],
      ...["--not-after", String(work.now + 3_600_000), "--key", "founder", "--reason", "Admit agent-1", ...repo],
    ]);
    const shown = await work.json<{ activePolicyDigest: string; policy: { keys: Record<string, { publicKey: string }> } }>(["policy", "show", ...repo]);
    expect(shown.activePolicyDigest).toBe(admitted.digest);
    expect(Object.keys(shown.policy.keys)).toEqual(["agent-1", "founder"]);
    expect(shown.policy.keys["agent-1"]!.publicKey).toBe(key.publicKey);

    await work.write("next/spec.md", "# Spec v1\nUpdated rules.\n");
    await work.write("next/policy.txt", "initial policy\n");
    await work.write("next/notes/changelog.md", "- Added v1 rules\n");
    const stage = await work.json<Appended>([
      ...["stage", "--from", "next", "--stage-id", "attempt-1", "--ttl-ms", "3600000", "--summary", "Propose v1", "--key", "agent-1"],
      ...repo,
    ]);
    const proposed = await work.json<{ manifest: object }>(["show", stage.digest, ...repo]);
    expect(proposed.manifest).toMatchObject({ kind: "stage", stageId: "attempt-1", ttlMs: 3_600_000, summary: "Propose v1", baseCommit: init.digest });

    const ticket = ["record", "--topic", "ticket", "--series", "rev-1", ...repo];
    const opened = await work.json<Appended>([...ticket, "--payload", '{"status":"open","priority":1}', "--key", "agent-1"]);
    const resolved = await work.json<Appended>([...ticket, "--payload", '{"status":"resolved"}', "--key", "founder"]);
    expect(resolved["prevRecordDigest"]).toBe(opened.digest);
    const note = ["record", "--topic", "note", "--payload", '{"title":"Rationale"}', "--ephemeral", "--target", stage.digest, "--key", "agent-1"];
    await work.json([...note, ...repo]);

    const diff = await work.json<{ stats: object; added: { path: string }[]; modified: { path: string }[] }>(["diff", "ref:main", stage.digest, ...repo]);
    expect(diff.stats).toEqual({ added: 1, modified: 1, deleted: 0, unchanged: 1 });
    expect(diff.added[0]!.path).toBe("notes/changelog.md");
    expect(diff.modified[0]!.path).toBe("spec.md");

    const promote = await work.json<Appended>(["promote", stage.digest, "--ref", "main", "--message", "Promote v1", "--key", "founder", ...repo]);
    const all = await work.json<{ entries: { kind: string; digest: string }[] }>(["timeline", "--order", "desc", ...repo]);
    expect(all.entries.map(({ kind }) => kind)).toEqual(["promote", "record", "record", "record", "stage", "policy", "inception"]);
    const main = await work.json<{ entries: { kind: string }[] }>(["timeline", "--ref", "main", "--limit", "1", ...repo]);
    expect(main.entries.map(({ kind }) => kind)).toEqual(["stage"]);
    const inspected = await work.json<Record<string, unknown>>(["inspect", ...repo]);
    expect(inspected).toMatchObject({
      repoId: init.repoId,
      logId: init.logId,
      lastSeq: 7,
      openStages: 0,
      artifactCounts: { inception: 1, policy: 1, stage: 1, record: 3, promote: 1 },
      refs: [{ ref: "main", mode: "tree", head: promote.digest }],
      lanes: [{ topic: "ticket", series: "rev-1", head: resolved.digest, length: 2 }],
    });

    const exported = await work.json<{ toSeq: number; mode: string }>(["export", "--out", "repo.ndjson", ...repo]);
    expect(exported).toMatchObject({ toSeq: 7, mode: "full", repoId: init.repoId, logId: init.logId });
    const bundle = await readFile(work.path("repo.ndjson"), "utf8");
    const keyFile = JSON.parse(await readFile(init.key.keyFile, "utf8")) as { privateKey: string };
    expect(keyFile.privateKey.length).toBeGreaterThan(50);
    expect(bundle).not.toContain(keyFile.privateKey);
    expect(bundle).not.toContain("privateKey");

    const verified = await work.json<{ repoId: string; artifactCount: number; fingerprint: { stateFingerprint: string } }>(["verify", "repo.ndjson"]);
    expect(verified).toMatchObject({ repoId: init.repoId, artifactCount: 7, refs: [{ ref: "main", head: promote.digest }] });
    expect(verified.fingerprint.stateFingerprint).toBe(inspected["stateFingerprint"]);

    const piped = await work.run(["export", ...repo]);
    expect(piped.stdout).toBe(bundle);
    const fromStdin = await work.json(["verify", "-"], { readStdin: async () => utf8Encode(piped.stdout) });
    expect(fromStdin).toEqual(verified);
    const fromBundle = await work.json<{ stats: object }>(["diff", init.digest, "ref:main", "--bundle", "repo.ndjson"]);
    expect(fromBundle.stats).toMatchObject({ added: 1, modified: 1 });
  });

  it("promotes with a quorum of a local key and a passkey that signs a prepared draft", async () => {
    await work.json(["init", "--rp-id", "bedstone.dev", "--key-id", "promoter-1"]);
    await work.json(["policy", "admit", "promoter-2", "--roles", "promoter", "--generate"]);
    await work.json(["policy", "admit", "agent-1", "--roles", "stage", "--generate"]);

    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const publicKey = bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
    const passkey = JSON.stringify({ type: "webauthn-es256", publicKey, credentialId: "Y3JlZGVudGlhbA" });
    const admitted = await work.json<Appended>(["policy", "admit", "passkey-1", "--public-key", passkey, "--roles", "promoter"]);
    expect(admitted["profile"]).toBe("webauthn-es256");
    await work.json(["policy", "set", "--k", "2", "--distinct-from-author", "true"]);

    await work.write("draft.md", "# Draft\n");
    const stage = await work.json<Appended>(["stage", "--file", "docs/spec.md=draft.md", "--key", "agent-1"]);
    expect(await work.failure(["promote", stage.digest, "--key", "promoter-2"])).toMatchObject({ code: "QuorumNotMet", required: 2, achieved: 1 });

    const promote = ["promote", stage.digest, "--key", "promoter-2", "--signer", "passkey-1"];
    expect((await work.failure(promote)).message).toContain("--prepare");
    const draft = await work.json<{ digest: string; webauthnChallenge: string }>([...promote, "--prepare", "promote.json"]);
    expect(bytesToBase64Url(hexBytes(draft.digest))).toBe(draft.webauthnChallenge);

    const authenticatorData = new Uint8Array(37);
    authenticatorData.set(await sha256(utf8Encode("bedstone.dev")));
    authenticatorData[32] = 0x05;
    const clientDataJson = utf8Encode(JSON.stringify({ type: "webauthn.get", challenge: draft.webauthnChallenge, origin: "https://bedstone.dev", crossOrigin: false }));
    const signed = new Uint8Array([...authenticatorData, ...(await sha256(clientDataJson))]);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, signed));
    const der = ecdsaP1363ToDer(raw);
    if (!der.ok) throw new Error(der.error.message);
    const assertion = {
      type: "webauthn-es256",
      sig: bytesToBase64Url(der.value),
      authenticatorData: bytesToBase64Url(authenticatorData),
      clientDataJson: bytesToBase64Url(clientDataJson),
      credentialId: "Y3JlZGVudGlhbA",
    };
    await work.write("passkey.json", JSON.stringify({ keyId: "passkey-1", digest: draft.digest, signature: assertion }));
    await work.json(["sign", "promote.json", "--key", "promoter-2", "--out", "promoter-2.json"]);

    const one = await work.failure(["submit", "promote.json", "--signature-file", "promoter-2.json"]);
    expect(one.message).toContain("passkey-1");
    const landed = await work.json<Appended>(["submit", "promote.json", "--signature-file", "promoter-2.json", "--signature-file", "passkey.json"]);
    expect(landed.digest).toBe(draft.digest);
    const { manifest } = await work.json<{ manifest: { signers: object[] } }>(["show", landed.digest]);
    expect(manifest.signers).toEqual([{ keyId: "promoter-2" }, { keyId: "passkey-1" }]);
    await work.json(["verify", "."]);
  });

  it("refuses a draft that was changed after it was prepared, and a signature over another artifact", async () => {
    await work.json(["init"]);
    await work.write("a.txt", "a\n");
    await work.json(["stage", "--file", "a.txt", "--summary", "one", "--prepare", "one.json"]);
    await work.json(["stage", "--file", "a.txt", "--summary", "two", "--prepare", "two.json"]);
    await work.json(["sign", "one.json", "--key", "founder", "--out", "one.sig.json"]);
    expect((await work.failure(["submit", "two.json", "--signature-file", "one.sig.json"])).message).toContain("another artifact");
    const changed = JSON.parse(await readFile(work.path("one.json"), "utf8")) as { manifest: { summary: string } };
    changed.manifest.summary = "three";
    await work.write("changed.json", JSON.stringify(changed));
    expect((await work.failure(["sign", "changed.json", "--key", "founder"])).code).toBe("DigestMismatch");
    await work.json(["submit", "one.json", "--signature-file", "one.sig.json"]);
    expect((await work.failure(["submit", "one.json", "--key", "founder"])).code).toBe("DuplicateArtifact");
  });

  it("reads, exports, stages, and promotes with --remote and a token, and keeps verify offline", async () => {
    const host = new TestHost({ now: () => work.now, token: "cap-tok-123" });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url(), "--token", "cap-tok-123"];
    const init = await work.json<Appended>(["init", ...remote]);
    await work.write("stage/hello.txt", "hello remote\n");
    host.forget();
    const stage = await work.json<Appended>(["stage", "--from", "stage", ...remote]);
    expect(host.paths()).toEqual(["GET /repos/demo/bundle", "PUT /repos/demo/blobs", "POST /repos/demo/artifacts"]);
    expect(new Set(host.requests.map(({ authorization }) => authorization))).toEqual(new Set(["Bearer cap-tok-123"]));
    expect(stage).toMatchObject({ repoId: init.repoId, seq: 2 });
    await work.json(["promote", stage.digest, ...remote]);
    await work.json(["export", "--out", "copy.ndjson", ...remote]);
    await work.json(["verify", "copy.ndjson", "--expected-id", init.repoId]);

    host.forget();
    expect((await work.failure(["verify", ...remote])).message).toContain("offline");
    expect(host.requests).toEqual([]);
    expect((await work.failure(["refs", "--remote", host.url(), "--token", "wrong"])).code).toBe("Unauthorized");
  });
});

function hexBytes(hex: string): Uint8Array {
  return Uint8Array.from(hex.match(/../g)!, (pair) => parseInt(pair, 16));
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}
