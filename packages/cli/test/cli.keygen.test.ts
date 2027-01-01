import { readFile, stat } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
import { KEY_PROFILES, keyFingerprint } from "@bedstone/core";
import { STANDARDS_REVISION, standardsGuidance, type KeyFile } from "../src/index.js";
import { Workspace, type Appended } from "./support/workspace.js";

interface Created {
  readonly profile: string;
  readonly keyFingerprint: string;
  readonly keyFile: string;
  readonly guidance: { readonly status: string; readonly revision: string };
}

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

describe("keygen", () => {
  it("creates an ML-DSA-65 key by default, in a private file, and prints no private half", async () => {
    const result = await work.run(["keygen", "founder", "--json"]);
    const created = result.json as Created;
    expect(created).toMatchObject({ keyId: "founder", profile: "ml-dsa-65", guidance: { status: "acceptable", revision: STANDARDS_REVISION } });
    expect((await stat(created.keyFile)).mode & 0o777).toBe(0o600);
    expect((await stat(work.path(".bedstone/keys"))).mode & 0o777).toBe(0o700);
    const file = JSON.parse(await readFile(created.keyFile, "utf8")) as KeyFile;
    expect(file).toMatchObject({ version: "0.3", id: "founder", type: "ml-dsa-65" });
    expect(file).not.toHaveProperty("companion");
    expect(result.stdout).not.toContain(file.privateKey);
    const fingerprint = await keyFingerprint({ type: file.type, publicKey: file.publicKey });
    expect(fingerprint.ok && fingerprint.value).toBe(created.keyFingerprint);
  });

  it.each([
    [["--type", "ml-dsa-65"], "ml-dsa-65", "acceptable"],
    [["--type", "ecdsa-p384"], "ecdsa-p384", "acceptable"],
    [["--type", "ecdsa-p256"], "ecdsa-p256", "deprecated"],
    [["--type", "ed25519"], "ed25519", "deprecated"],
    [["--hybrid-with", "ecdsa-p384"], "ecdsa-p384+ml-dsa-65", "acceptable"],
    [["--type", "ml-dsa-65", "--hybrid-with", "ecdsa-p256"], "ecdsa-p256+ml-dsa-65", "acceptable"],
    [["--type", "ed25519", "--companion", "ml-dsa-65"], "ed25519+ml-dsa-65", "acceptable"],
  ])("creates a key that signs, with %j", async (options, profile, status) => {
    const created = await work.json<Created>(["keygen", "signer", ...options]);
    expect(created).toMatchObject({ profile, guidance: { profile, status } });
    await work.json(["init", "--key", "signer"]);
    const record = await work.json<Appended>(["record", "--topic", "note"]);
    const { manifest } = await work.json<{ manifest: { signatures: { type: string; companion?: object }[] } }>(["show", record.digest]);
    expect(manifest.signatures[0]!.type).toBe(profile.split("+")[0]);
    expect("companion" in manifest.signatures[0]!).toBe(profile.includes("+"));
    await work.json(["verify", "."]);
  });

  it.each([
    [["--type", "rsa"], "Unknown key type"],
    [["--type", "webauthn-es256"], "authenticator"],
    [["--hybrid-with", "webauthn-es256"], "authenticator"],
    [["--hybrid-with", "ml-dsa-65"], "classical half"],
    [["--type", "ed25519", "--hybrid-with", "ecdsa-p256"], "classical half"],
    [["--companion", "ml-dsa-65"], "classical --type"],
    [["--type", "ecdsa-p256", "--companion", "ed25519"], "classical --type"],
  ])("refuses %j", async (options, message) => {
    expect((await work.failure(["keygen", "signer", ...options])).message).toContain(message);
  });

  it("refuses a key ID that the protocol does not allow, and a second key with the same name", async () => {
    expect((await work.failure(["keygen", "../evil"])).message).toContain("not a key ID");
    await work.json(["keygen", "signer"]);
    expect((await work.failure(["keygen", "signer"])).message).toContain("already exists");
  });

  it("prints the guidance of Appendix A for people", async () => {
    const text = await work.text(["keygen", "old", "--type", "ed25519"]);
    expect(text).toContain("standards: deprecated.");
    expect(text).toContain("disallowed for new standalone signatures after 2027-12-31");
    expect(text).toContain("Pair with ML-DSA-65, or retire, before 2028.");
  });
});

describe("the data of Appendix A", () => {
  const [Y2028, Y2029, Y2033] = [Date.UTC(2028, 0, 1), Date.UTC(2029, 0, 1), Date.UTC(2033, 0, 1)];
  const at = (profile: (typeof KEY_PROFILES)[number], ms: number): string => standardsGuidance(profile, ms).status;

  it("changes status at exactly the boundaries of the appendix", () => {
    for (const profile of KEY_PROFILES) {
      if (profile === "ml-dsa-65" || profile.includes("+")) {
        for (const ms of [0, Y2028, Y2029, Y2033]) expect(at(profile, ms), profile).toBe("acceptable");
      } else if (profile === "ecdsa-p384") {
        expect([Y2029 - 1, Y2029, Y2033 - 1, Y2033].map((ms) => at(profile, ms))).toEqual(["acceptable", "deprecated", "deprecated", "legacy-only"]);
      } else {
        expect([0, Y2028 - 1, Y2028].map((ms) => at(profile, ms)), profile).toEqual(["deprecated", "deprecated", "legacy-only"]);
      }
    }
  });
});
