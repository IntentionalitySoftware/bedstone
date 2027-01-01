/** Evaluates conformance vectors (specs/v0.3.md §22.2). Returns the value to compare with `expected`. */

/** The detail members that §20 names. Every other member of an error is diagnostic. */
const NORMATIVE_DETAIL = {
  QuorumNotMet: ["reason", "required", "achieved", "stageDigest", "evaluatedPolicy", "unmetGates", "nextActions"],
  ReferenceUnresolved: ["digest"],
  BlobUnavailable: ["sha256"],
};

function failure(error) {
  const detail = (NORMATIVE_DETAIL[error.code] ?? []).filter((name) => error[name] !== undefined);
  return { ok: false, errorCode: error.code, ...Object.fromEntries(detail.map((name) => [name, error[name]])) };
}

/** A result without the free text of its evidence gaps, which is never compared (§19.4). */
export function comparable(result) {
  if (result.reads) return { ...result, reads: result.reads.map(comparable) };
  if (!result.evidenceGaps) return result;
  const isFreeText = (message) => typeof message === "string" && message !== "";
  return { ...result, evidenceGaps: result.evidenceGaps.map((gap) => (isFreeText(gap.message) ? { ...gap, message: true } : gap)) };
}

/** What a read answers from when it follows a delta: the replica alone, without blobs (§22.2). */
const asOpened = (state) => ({ bundle: { header: { blobs: "none" }, blobs: new Map(), checkpoints: [] }, state });

const outcome = (result, view = (value) => value) => (result.ok ? { ok: true, ...view(result.value) } : failure(result.error));

/** Whether an artifact is discarded with the stages in `discarded`: an approval or an ephemeral record of one (§13.3). */
export function goesWith(artifact, discarded) {
  if (artifact.kind === "approval") return discarded.has(artifact.targetDigest);
  return artifact.kind === "record" && artifact.ephemeral === true && artifact.targetDigests.some((target) => discarded.has(target));
}

/**
 * `load` returns the bytes of a fixture by its path in the suite. A fixture is decoded and verified
 * once, however many vectors use it.
 */
export function createEvaluator(core, load) {
  const opened = new Map();

  /** The decoded bundle and its verified state. Its checkpoint records are not looked at. */
  function open(fixture) {
    if (!opened.has(fixture)) {
      opened.set(
        fixture,
        (async () => {
          const bundle = await core.decodeBundle(await load(fixture));
          if (!bundle.ok) throw new Error(`${fixture} does not decode: ${bundle.error.message}`);
          const state = await core.verifyRepository(
            bundle.value.artifacts.map(({ seq, digest, artifact }) => ({ seq, digest, artifact })),
          );
          if (!state.ok) throw new Error(`${fixture} does not verify: ${state.error.message}`);
          return { bundle: bundle.value, state: state.value };
        })(),
      );
    }
    return opened.get(fixture);
  }

  async function submit({ fixture, input }) {
    const { bundle, state } = await open(fixture);
    const { candidate, nowMs, verifyBlobs } = input;
    return core.verifyCandidate(state, candidate, {
      ...(nowMs !== undefined ? { nowMs } : {}),
      ...(verifyBlobs ? { blobs: bundle.blobs } : {}),
    });
  }

  /** The log without these stages, the stages that integrate them, and the approvals and ephemeral records of either (§13.3). */
  async function collect(state, digests) {
    const discarded = new Set(digests);
    for (const [digest, { lineage }] of state.stages) {
      if (digests.some((collected) => lineage.has(collected))) discarded.add(digest);
    }
    const kept = state.log.filter(({ digest, artifact }) => !discarded.has(digest) && !goesWith(artifact, discarded));
    const verified = await core.verifyRepository(kept.map(({ seq, digest, artifact }) => ({ seq, digest, artifact })));
    if (!verified.ok) throw new Error(`The collected log does not verify: ${verified.error.message}`);
    return verified.value;
  }

  const categories = {
    async crypto({ input }) {
      const { keyType, publicKey, signature, digest, message, ...rest } = input;
      if (keyType === "webauthn-es256") {
        const verified = await core.verifyAssertion({ publicKey, signature, digest, ...rest });
        return outcome(verified, () => ({ valid: true }));
      }
      const bytes = digest === undefined ? core.base64UrlToBytes(message) : { ok: true, value: core.signingInput(digest) };
      if (!bytes.ok) return failure(bytes.error);
      const valid = await core.verifySignature({ keyType, publicKey, signature, message: bytes.value });
      return outcome(valid, (value) => ({ valid: value }));
    },

    async verify({ fixture, input }) {
      return outcome(await core.verifyBundle(await load(fixture), input), ({ result }) => result);
    },

    async accept(vector) {
      return outcome(await submit(vector), ({ digest }) => ({ digest }));
    },

    async promote_error(vector) {
      return outcome(await submit(vector), ({ digest }) => ({ digest }));
    },

    async gates({ fixture, input }) {
      const { state } = await open(fixture);
      return outcome(core.evaluateStageGates(state, input.stageDigest, input.asOfMs));
    },

    async checkpoint({ fixture, input: { atSeq, ...options } }) {
      const { bundle, state } = await open(fixture);
      const described = await core.stateAt(state, atSeq);
      if (!described) return { ok: false, errorCode: "BindingMismatch" };
      return outcome(await core.verifyCheckpoint(described, bundle.checkpoints.at(-1).checkpoint, options));
    },

    async durable({ fixture, input: { atSeq, collect: collected } }) {
      const { state: whole } = await open(fixture);
      const log = collected ? await collect(whole, collected) : whole;
      const state = atSeq === undefined ? log : await core.stateAt(log, atSeq);
      const fingerprint = core.computeStateFingerprint(state);
      return { ok: true, durableCount: fingerprint.durableCount, durableOrder: [...state.durableOrder], fingerprint };
    },

    async fingerprint({ fixture, input: { atSeq } }) {
      const { state } = await open(fixture);
      return atSeq === undefined
        ? { ok: true, ...core.computeStateFingerprint(state) }
        : outcome(core.stateFingerprintAt(state, atSeq));
    },

    async sync({ fixture, input: { baseFixture, cursor, pinnedCheckpoint, verifyBlobs, reads, ...options } }) {
      const { bundle, state } = await open(baseFixture);
      const replica = { state, cursor, ...(pinnedCheckpoint ? { pinnedCheckpoint } : {}) };
      const held = verifyBlobs ? { blobs: bundle.blobs } : {};
      const applied = await core.applyDelta(replica, await load(fixture), { ...options, ...held });
      if (!applied.ok || !reads) return outcome(applied, ({ result }) => result);
      const after = Symbol("the replica after the delta");
      opened.set(after, asOpened(applied.value.replica.state));
      const answers = [];
      for (const { category, input } of reads) answers.push(await categories[category]({ fixture: after, input }));
      opened.delete(after);
      return outcome(applied, ({ result }) => ({ ...result, reads: answers }));
    },

    async export({ fixture, input: { sinceSeq } }) {
      const { bundle, state } = await open(fixture);
      // The fixture says where its log ends, which is after its last artifact when that end was collected (§13.3).
      const { logId, toSeq } = bundle.header;
      const encode = async (cursor) => outcome(await core.encodeBundle(state, { logId, toSeq, ...cursor, blobs: "none" }), (text) => ({ bundle: text }));
      // Position 0 is before every artifact, so what follows it is the whole log (§16.6).
      if (sinceSeq === 0) return encode({});
      const base = core.stateFingerprintAt(state, sinceSeq);
      return base.ok ? encode({ sinceSeq, baseStateFingerprint: base.value.stateFingerprint }) : failure(base.error);
    },

    async timeline({ fixture, input }) {
      const { state } = await open(fixture);
      return outcome(core.timeline(state, input));
    },

    async diff({ fixture, input: { from, to, bounds } }) {
      const { state } = await open(fixture);
      return outcome(core.diff(state, from, to, bounds));
    },

    async changes({ fixture, input: { from, to, bounds } }) {
      const { bundle, state } = await open(fixture);
      const blobs = bundle.header.blobs === "all" ? bundle.blobs : undefined;
      return outcome(await core.changes(state, from, to, { ...(bounds ? { bounds } : {}), ...(blobs ? { blobs } : {}) }));
    },

    async policy_source({ fixture, input: { sourceFixture } }) {
      const [{ state }, source] = [await open(fixture), await open(sourceFixture)];
      return outcome(core.policyMatchesSource(state, source.state));
    },

    async blame({ fixture, input: { subject, pathOrRange, bounds } }) {
      const { state } = await open(fixture);
      return outcome(core.blame(state, subject, pathOrRange, bounds));
    },

    async explain({ fixture, input }) {
      const { bundle, state } = await open(fixture);
      const blobs = bundle.header.blobs === "all" ? bundle.blobs : undefined;
      return outcome(await core.explainArtifact({ source: "bundle", ...input, state, ...(blobs ? { blobs } : {}) }));
    },
  };

  return (vector) => {
    const evaluate = categories[vector.category];
    if (!evaluate) throw new Error(`Unknown category ${vector.category}`);
    return evaluate(vector);
  };
}
