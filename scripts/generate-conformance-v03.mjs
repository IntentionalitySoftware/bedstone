#!/usr/bin/env node
/**
 * Generates conformance/v0.3: vectors, fixtures, and public test keys. Build @bedstone/core first.
 *
 * Every key comes from a fixed seed, so keys and digests are stable. ML-DSA-65 and ECDSA signatures
 * are randomized, so a new run changes signature bytes: commit its output, and never run it in a test.
 *
 * keys/interop-probe.json and keys/known-answers.json are inputs, and are left as they are.
 */
import { rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as core from "../packages/core/dist/index.js";
import { createKit } from "../packages/core/scripts/kit.mjs";
import { Suite } from "../packages/core/scripts/vectors/suite.mjs";
import { encodingVectors } from "../packages/core/scripts/vectors/encoding.mjs";
import { cryptoVectors } from "../packages/core/scripts/vectors/crypto.mjs";
import { keyPolicyVectors, signerVectors } from "../packages/core/scripts/vectors/signers.mjs";
import { policyVectors } from "../packages/core/scripts/vectors/policy.mjs";
import { liveVectors } from "../packages/core/scripts/vectors/live.mjs";
import { promotionVectors } from "../packages/core/scripts/vectors/promotion.mjs";
import { gateVectors } from "../packages/core/scripts/vectors/gates.mjs";
import { delegationVectors, revocationVectors } from "../packages/core/scripts/vectors/authority.mjs";
import { recordVectors, refModeVectors } from "../packages/core/scripts/vectors/records.mjs";
import { durabilityVectors, fingerprintVectors } from "../packages/core/scripts/vectors/durability.mjs";
import { checkpointVectors, syncVectors } from "../packages/core/scripts/vectors/checkpoints.mjs";
import { blameVectors, changesVectors, diffVectors, timelineVectors } from "../packages/core/scripts/vectors/reads.mjs";
import { ephemeralVectors } from "../packages/core/scripts/vectors/ephemeral.mjs";
import { pathGateVectors } from "../packages/core/scripts/vectors/path-gates.mjs";
import { originVectors, provenanceVectors } from "../packages/core/scripts/vectors/provenance.mjs";
import { treeDeltaVectors } from "../packages/core/scripts/vectors/tree-deltas.mjs";
import { explainVectors } from "../packages/core/scripts/vectors/explain.mjs";

const DIRECTORY = fileURLToPath(new URL("../conformance/v0.3/", import.meta.url));
const SECTIONS = [encodingVectors, cryptoVectors, signerVectors, keyPolicyVectors, policyVectors, liveVectors, promotionVectors, gateVectors, pathGateVectors, delegationVectors, revocationVectors, recordVectors, ephemeralVectors, refModeVectors, treeDeltaVectors, originVectors, provenanceVectors, durabilityVectors, fingerprintVectors, checkpointVectors, syncVectors, timelineVectors, diffVectors, changesVectors, blameVectors, explainVectors];

const kit = createKit(core);
const suite = new Suite(core, kit);
for (const section of SECTIONS) await section(suite);

if (suite.problems.length > 0) {
  console.error(suite.problems.join("\n"));
  console.error(`${suite.problems.length} of ${suite.vectors.length} vectors do not match the specification`);
  process.exit(1);
}
rmSync(`${DIRECTORY}fixtures`, { recursive: true, force: true });
const json = (value) => `${JSON.stringify(value, null, 2)}\n`;
suite.write(DIRECTORY, {
  "keys/test-keys.json": json({
    description: "Public keys of the signers in the fixtures, by name and profile. Each private key is derived from its name by packages/core/scripts/kit.mjs. Never use one for anything else.",
    keys: await kit.publicKeys(),
  }),
});
writeFileSync(
  `${DIRECTORY}vectors.json`,
  json({
    schemaVersion: 2,
    protocolVersion: "0.3",
    description: "Bedstone v0.3 conformance vectors. specs/v0.3.md is the oracle: an expected value is correct because the specification says so.",
    vectors: suite.vectors,
  }),
);
console.log(`${suite.vectors.length} vectors and ${suite.fixtures.size} fixtures`);
