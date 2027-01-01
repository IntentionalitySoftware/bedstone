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

/** A delegated signer entry for `make` and its callers. */
export const delegated = (delegation, keyId = "agent", key) => ({ keyId, delegation, ...(key ? { key } : {}) });
