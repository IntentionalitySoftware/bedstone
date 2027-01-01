import type { KeyProfile } from "@bedstone/core";

/**
 * Appendix A of the specification, shipped as data. It is informative: nothing here changes what a
 * verifier accepts. When NIST revises its schedule, edit this file.
 */
export const STANDARDS_REVISION = "NIST transition schedule as revised on 2026-12-30";

export type StandardsStatus = "acceptable" | "deprecated" | "legacy-only";

export interface StandardsGuidance {
  readonly profile: KeyProfile;
  /** The status of new signatures by this profile at the time asked about. */
  readonly status: StandardsStatus;
  readonly schedule: string;
  readonly guidance: string;
  readonly revision: string;
}

interface Entry {
  readonly schedule: string;
  readonly guidance: string;
  /** Each status from its start time on, latest first. The last one has no start. */
  readonly timeline: readonly (readonly [from: number, status: StandardsStatus])[];
}

const YEAR_2028 = 1_830_297_600_000;
const YEAR_2029 = 1_861_920_000_000;
const YEAR_2033 = 1_988_150_400_000;

const ML_DSA: Entry = {
  schedule: "Acceptable",
  guidance: "Default for new keys and new repositories.",
  timeline: [[0, "acceptable"]],
};
const HYBRID: Entry = {
  schedule: "Protection rests on the ML-DSA-65 component",
  guidance: "Use when a hardware or platform authenticator can only hold a classical key.",
  timeline: [[0, "acceptable"]],
};
const P384: Entry = {
  schedule: "Acceptable through 2028-12-31; deprecated from 2029-01-01; planned disallowed after 2032-12-31",
  guidance: "Acceptable standalone for now. Plan a hybrid or ML-DSA-65 replacement.",
  timeline: [[YEAR_2033, "legacy-only"], [YEAR_2029, "deprecated"], [0, "acceptable"]],
};
const SMALL_CURVE: Entry = {
  schedule: "Deprecated since 2026-12-30; disallowed for new standalone signatures after 2027-12-31",
  guidance:
    "Keep for existing hardware, passkeys, interoperability, and legacy verification. Pair with ML-DSA-65, or retire, before 2028.",
  timeline: [[YEAR_2028, "legacy-only"], [0, "deprecated"]],
};

const STANDARDS: Readonly<Record<KeyProfile, Entry>> = {
  "ml-dsa-65": ML_DSA,
  "ecdsa-p384+ml-dsa-65": HYBRID,
  "ecdsa-p256+ml-dsa-65": HYBRID,
  "ed25519+ml-dsa-65": HYBRID,
  "webauthn-es256+ml-dsa-65": HYBRID,
  "ecdsa-p384": P384,
  "ecdsa-p256": SMALL_CURVE,
  ed25519: SMALL_CURVE,
  "webauthn-es256": SMALL_CURVE,
};

export function standardsGuidance(profile: KeyProfile, atMs: number): StandardsGuidance {
  const { schedule, guidance, timeline } = STANDARDS[profile];
  const [, status] = timeline.find(([from]) => atMs >= from) ?? timeline.at(-1)!;
  return { profile, status, schedule, guidance, revision: STANDARDS_REVISION };
}
