import { jsonDifferences, type JsonDifference } from "./changes.js";
import { err, ok, type PlainError, type Result } from "./errors.js";
import { notFound, type RepositoryState } from "./state.js";
import type { JsonValue } from "./strict-json.js";
import type { Policy } from "./types.js";

/** The result of §4.8. */
export interface PolicySourceMatch {
  readonly matched: boolean;
  readonly sourcePolicyDigest: string;
  /** From the source policy (`before`) to the active policy (`after`). */
  readonly differences: readonly JsonDifference[];
}

function withoutSource({ policySource: _, ...policy }: Policy): JsonValue {
  return policy as unknown as JsonValue;
}

/** Checks the signed claim that the active policy was copied from a policy of `sourceState` (§4.8). */
export function policyMatchesSource(
  state: RepositoryState,
  sourceState: RepositoryState,
): Result<PolicySourceMatch, PlainError> {
  const { policySource } = state.activePolicy;
  if (!policySource) return err(notFound("The active policy names no source"));
  if (policySource.repoId !== sourceState.repoId) {
    return err({ code: "BindingMismatch", message: "The active policy names a source in another repository" });
  }
  const sourcePolicyDigest = policySource.artifactDigest;
  const source = sourceState.getEntry(sourcePolicyDigest)?.artifact;
  if (!source) return err(notFound(`The source repository has no artifact ${sourcePolicyDigest}`));
  if (source.kind !== "inception" && source.kind !== "policy") {
    return err({ code: "BindingMismatch", message: `The named source is a ${source.kind}, which carries no policy` });
  }
  const differences = jsonDifferences(withoutSource(source.policy), withoutSource(state.activePolicy));
  return ok({ matched: differences.length === 0, sourcePolicyDigest, differences });
}
