import type {
  ArtifactVerificationContext,
  FileTree,
  Policy,
  SignedArtifact,
  StageProjection,
  VerifiedArtifactEntry,
} from "@bedstone/core";

export interface RepositoryIdentity {
  readonly bedstoneId: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly activePolicy: Policy;
  readonly activePolicyDigest: string;
  readonly inceptionDigest: string;
}

/** The indexed rows @bedstone/core may ask for while it verifies one artifact. */
export interface VerificationRows {
  artifact(digest: string): Promise<VerifiedArtifactEntry | undefined>;
  refHead(ref: string): Promise<string | undefined>;
  refTree(ref: string): Promise<FileTree | undefined>;
  policyDigestAt(digest: string): Promise<string | undefined>;
  policy(policyDigest: string): Promise<Policy | undefined>;
  stage(digest: string): Promise<StageProjection | undefined>;
  approvalDigestsFor(targetDigest: string): Promise<readonly string[]>;
  ticketHead(ticketId: string): Promise<string | undefined>;
}

class RowNotLoaded extends Error {}

/**
 * Lets @bedstone/core's synchronous `ArtifactVerificationContext` read from asynchronous SQLite. A lookup of a row that
 * is not loaded yet aborts the evaluation; `run` loads the row and evaluates again. Every row is read once, so the
 * final evaluation sees one fixed set of rows and its result is the one a synchronous database would have given.
 */
export class VerificationSnapshot {
  private readonly loaded = new Map<string, unknown>();
  private readonly missing = new Map<string, () => Promise<unknown>>();
  private readonly context: ArtifactVerificationContext;

  constructor(
    readonly identity: RepositoryIdentity,
    rows: VerificationRows,
  ) {
    const getPolicyDigestAtArtifact = (digest: string) =>
      this.lookup(`policyDigestAt:${digest}`, () => rows.policyDigestAt(digest));
    const getArtifact = (digest: string) =>
      this.lookup(`artifact:${digest}`, () => rows.artifact(digest));
    this.context = {
      ...identity,
      hasArtifact: (digest) => getArtifact(digest) !== undefined,
      getArtifact,
      getRefHead: (ref) => this.lookup(`refHead:${ref}`, () => rows.refHead(ref)),
      getRefTree: (ref) => this.lookup(`refTree:${ref}`, () => rows.refTree(ref)),
      getPolicyDigestAtArtifact,
      getPolicyAtArtifact: (digest) => {
        const policyDigest = getPolicyDigestAtArtifact(digest);
        return policyDigest === undefined
          ? undefined
          : this.lookup(`policy:${policyDigest}`, () => rows.policy(policyDigest));
      },
      getStage: (digest) => this.lookup(`stage:${digest}`, () => rows.stage(digest)),
      getApprovalDigestsForTarget: (target) =>
        this.lookup(`approvals:${target}`, () => rows.approvalDigestsFor(target)),
      getTicketLastDelta: (ticketId) =>
        this.lookup(`ticket:${ticketId}`, () => rows.ticketHead(ticketId)),
    };
  }

  /** Loads the rows verification of `artifact` is known to need, so it normally evaluates only once or twice. */
  async preload(artifact: SignedArtifact): Promise<void> {
    if (artifact.kind === "inception") return;
    const { context } = this;
    const lookups: Array<() => unknown> = [];
    for (const parent of new Set(artifact.parents)) {
      // One missing parent already makes the artifact invalid, so the rest are not worth reading.
      if ((await this.run(() => context.getArtifact(parent))) === undefined) break;
      lookups.push(() => context.getPolicyAtArtifact(parent));
    }
    if ("policy_ref" in artifact && artifact.policy_ref !== undefined) {
      const policyRef = artifact.policy_ref;
      lookups.push(() => context.getArtifact(policyRef), () => context.getPolicyAtArtifact(policyRef));
    }
    if (artifact.kind === "commit" || artifact.kind === "promote" || artifact.kind === "policy") {
      const { ref } = artifact;
      lookups.push(() => context.getRefHead(ref), () => context.getRefTree(ref));
    }
    if (artifact.kind === "promote") {
      const target = artifact.stage_digest;
      lookups.push(() => context.getStage(target), () => context.getArtifact(target));
      lookups.push(() => {
        const digests = context.getApprovalDigestsForTarget!(target);
        for (const digest of [...digests, ...(artifact.approval_digests ?? [])]) {
          this.attempt(() => context.getArtifact(digest));
        }
      });
    }
    await this.run(() => {
      for (const lookup of lookups) this.attempt(lookup);
    });
  }

  getStage(digest: string): Promise<StageProjection | undefined> {
    return this.run((context) => context.getStage(digest));
  }

  async run<T>(
    evaluate: (context: ArtifactVerificationContext) => T | Promise<T>,
  ): Promise<T> {
    for (;;) {
      this.missing.clear();
      let outcome: { readonly value: T } | { readonly error: unknown };
      try {
        outcome = { value: await evaluate(this.context) };
      } catch (error) {
        outcome = { error };
      }
      if (this.missing.size === 0) {
        if ("error" in outcome) throw outcome.error;
        return outcome.value;
      }
      for (const [key, load] of Array.from(this.missing)) {
        this.loaded.set(key, await load());
      }
    }
  }

  private attempt(lookup: () => unknown): void {
    try {
      lookup();
    } catch (error) {
      if (!(error instanceof RowNotLoaded)) throw error;
    }
  }

  private lookup<T>(key: string, load: () => Promise<T>): T {
    if (this.loaded.has(key)) return this.loaded.get(key) as T;
    this.missing.set(key, load);
    throw new RowNotLoaded(key);
  }
}
