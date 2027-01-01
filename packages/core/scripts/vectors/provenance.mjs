import { ORIGIN, T0 } from "../kit.mjs";
import { base } from "./worlds.mjs";

const APP = "https://app.bedstone.example";
const ELSEWHERE = `bedstone:${"1".repeat(64)}`;
const DIGEST = "a".repeat(64);

/** What a policy says about WebAuthn origins (§3.6). */
export async function originVectors(suite) {
  const { kit } = suite;
  const log = await base(kit, { keys: { phone: { profile: "webauthn-es256", roles: ["promoter", "steward", "observer"] } } });
  const from = (origin) => ({ by: { keyId: "phone", assertion: { origin } } });
  const moved = log.clone();
  await moved.setPolicy({ allowedOrigins: [APP] });
  const records = (id, description, world, origin, expect) => suite.append(id, description, world, ["record", world.recordBody(), from(origin)], expect);
  await records("policy-allowed-origins-replaces-inception", "An assertion from the origin that the policy allows", moved, APP);
  await records("neg-policy-allowed-origins-old-origin", "An assertion from the origin that only the inception artifact allows", moved, ORIGIN, "SignatureInvalid");
  const removed = moved.clone();
  const { allowedOrigins, ...policy } = removed.policy;
  await removed.push("policy", { policy });
  await records("policy-allowed-origins-removed", "An assertion from the inception origin after a policy without allowedOrigins", removed, ORIGIN);
  const update = (id, description, origin, expect) => log.policyBody({ allowedOrigins: [APP] }).then((body) => suite.append(id, description, log, ["policy", body, from(origin)], expect));
  await update("policy-allowed-origins-update-signed-from-old-origin", "A policy that changes the origins, signed from the origin in force", ORIGIN);
  await update("neg-policy-allowed-origins-new-origin-too-early", "A policy that changes the origins, signed from the origin that only it allows", APP, "SignatureInvalid");
  const invalid = async (suffix, description, origins) => suite.append(`neg-policy-allowed-origins-${suffix}`, description, log, ["policy", await log.policyBody({ allowedOrigins: origins })], "InvalidManifest");
  await invalid("other-rp-id", "A policy allows an origin of another relying party", ["https://elsewhere.example"]);
  await invalid("empty", "A policy allows no origin", []);
  await invalid("duplicate", "A policy lists an origin twice", [APP, APP]);
  const root = await base(kit, { policyOrigins: ["https://elsewhere.example"] });
  await suite.verify("neg-inception-policy-allowed-origins-other-rp-id", "The policy of an inception artifact allows an origin of another relying party", root, "InvalidManifest");
}

/** Signed claims about other repositories (§4.8, §5.2, §5.10). */
export async function provenanceVectors(suite) {
  const { kit } = suite;
  const forkedFrom = { repoId: ELSEWHERE, artifactDigest: DIGEST, stateFingerprint: `sha256:${DIGEST}` };
  const fork = await base(kit, { forkedFrom });
  await suite.verify("inception-forked-from", "An inception artifact that names the repository it was forked from", fork, { toSeq: 1 });
  await suite.add("explain-inception-forked-from", "explain", "The same inception artifact", { fixture: await suite.log("inception-forked-from", fork), input: { subject: { ref: "main" }, asOfMs: T0 + 1000 }, expect: { status: "active", details: { forkedFrom, allowedOrigins: [ORIGIN] } } });
  const forks = async (suffix, description, claim) => suite.verify(`neg-inception-forked-from-${suffix}`, description, await base(kit, { forkedFrom: claim }), "InvalidManifest");
  await forks("bare-repo-id", "forkedFrom with a repository ID that lacks its prefix", { ...forkedFrom, repoId: "1".repeat(64) });
  await forks("unknown-member", "forkedFrom with an unknown member", { ...forkedFrom, ref: "main" });
  await forks("missing-digest", "forkedFrom without an artifact digest", { repoId: ELSEWHERE });

  const log = await base(kit);
  const target = { repoId: ELSEWHERE, digest: DIGEST };
  const externalTargets = [target, { ...target, digest: "b".repeat(64) }, { ...target, repoId: `bedstone:${"2".repeat(64)}` }];
  const record = await log.record({ externalTargets }, { by: "auditor" });
  await suite.verify("record-external-targets", "A record about three artifacts of two other repositories", log, { toSeq: 2 });
  await suite.add("explain-record-external-targets", "explain", "The same record", { fixture: await suite.log("record-external-targets", log), input: { subject: { digest: record }, asOfMs: log.now }, expect: { details: { targetDigests: [], externalTargets } } });
  const invalid = (suffix, description, targets) => suite.append(`neg-record-external-targets-${suffix}`, description, log, ["record", log.recordBody({ externalTargets: targets })], "InvalidManifest");
  await invalid("empty", "An empty list of external targets", []);
  await invalid("duplicate", "One external target listed twice", [target, target]);
  await invalid("257", "257 external targets", Array.from({ length: 257 }, (_, i) => ({ ...target, digest: i.toString(16).padStart(64, "0") })));
  await invalid("unknown-member", "An external target with an unknown member", [{ ...target, ref: "main" }]);

  await policySourceVectors(suite);
}

async function policySourceVectors(suite) {
  const { kit } = suite;
  const template = await base(kit);
  await template.setPolicy({ protectedRefs: ["release"], maxDelegationTtlMs: 60_000 });
  const commit = await template.commit();
  const sourceFixture = await suite.log("policy-source-template", template);
  const source = { repoId: template.repoId, artifactDigest: template.policyDigest };
  const check = async (id, description, changes, expect, input = { sourceFixture }) => {
    const log = await base(kit, { protectedRefs: ["release"], maxDelegationTtlMs: 60_000, ...changes });
    await suite.add(id, "policy_source", description, { fixture: await suite.log(`${id}-log`, log), input, expect });
  };
  await check("policy-source-matched", "A policy that equals the one it was copied from", { policySource: source }, { matched: true, sourcePolicyDigest: template.policyDigest, differences: [] });
  await check("policy-source-differences", "A copy with one value changed, one member left out, and one added", { policySource: source, maxDelegationTtlMs: 120_000, protectedRefs: undefined, pinRoles: [] }, {
    matched: false, sourcePolicyDigest: template.policyDigest,
    differences: [{ pointer: "/maxDelegationTtlMs", before: 60_000, after: 120_000 }, { pointer: "/pinRoles", after: [] }, { pointer: "/protectedRefs", before: ["release"] }],
  });
  await check("neg-policy-source-absent", "A policy that names no source", {}, "NotFound");
  await check("neg-policy-source-unknown-artifact", "A source that the other repository does not hold", { policySource: { ...source, artifactDigest: DIGEST } }, "NotFound");
  await check("neg-policy-source-other-repository", "A source in a repository other than the one supplied", { policySource: { ...source, repoId: ELSEWHERE } }, "BindingMismatch");
  await check("neg-policy-source-not-a-policy", "A source that is a commit", { policySource: { ...source, artifactDigest: commit } }, "BindingMismatch");
}
