/** Repositories that the vectors start from. */

export const CAST = {
  founder: ["promoter", "steward"],
  deputy: ["promoter", "steward"],
  builder: ["contributor", "stage"],
  reviewer: { roles: ["approver"], approvalScopes: ["security", "legal"] },
  auditor: ["observer"],
  witness: [],
};

/** A repository with one key for each job, all Ed25519 so that fixtures stay small. */
export const base = (kit, { keys = {}, ...policy } = {}, options) => kit.start({ keys: { ...CAST, ...keys }, ...policy }, options);

export const SECURITY_GATE = { scope: "security", k: 1 };

/** A `sync` vector: a replica that holds `held`, with its cursor at `seq`, applies what `log` has after it. */
export async function syncFrom(suite, id, description, log, held, seq, expect, input = {}) {
  const logId = suite.kit.logIdOf(id);
  return suite.add(id, "sync", description, {
    fixture: suite.fixture(id, await suite.kit.delta(log, { logId, since: seq })),
    input: { baseFixture: await suite.log(`${id}-replica`, held, { logId, toSeq: seq }), cursor: { logId, seq }, ...input },
    expect: { cursor: { logId, seq: log.entries.at(-1).seq }, ...expect },
  });
}

/** A delegated signer entry for `make` and its callers. */
export const delegated = (delegation, keyId = "agent", key) => ({ keyId, delegation, ...(key ? { key } : {}) });
