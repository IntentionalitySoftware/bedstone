import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  BEDSTONE_ERROR_CODES,
  buildUnsignedCheckpoint,
  bytesToBase64Url,
  canonicalizeJcs,
  computeCheckpointDigest,
  computeDelegationCertDigest,
  computePermanentNonBranchDigest,
  createMemoryBlobStore,
  decodeBundle,
  digestManifest,
  evaluateStageGates,
  isStageExpiredAt,
  FORMAT_VERSION,
  formatBedstoneId,
  hexToBytes,
  sha256Hex,
  signArtifactWithDelegation,
  signCheckpoint,
  signDelegationCertificate,
  signEd25519,
  utf8Encode,
  verifyArtifact,
  verifyCheckpoint,
  verifyRepository,
  type AlertManifestUnsigned,
  type AlertSeverity,
  type ApprovalManifestUnsigned,
  type BedstoneError,
  type CheckpointUnsigned,
  type DelegatableArtifactKind,
  type DelegationCertificate,
  type DelegationCertificateUnsigned,
  type FileTree,
  type GeneratedEd25519KeyPair,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PinnedCheckpoint,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type Result,
  type SignedArtifact,
  type SignedCheckpoint,
  type SignerEntry,
  type StageGateEvaluation,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
  type TicketStatus,
  type VerifiedRepoState,
} from "../../packages/core/dist/index.js";
import { issueCapabilityTokenHs256 } from "../../packages/cloudflare/dist/tokens.js";
import {
  encodeBlobMapBase64Url,
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeLargeTextBlob,
  makeTreeWithBlobs,
  mustSignEd25519,
  signArtifactWebAuthn,
  signDigestWebAuthn,
  type GeneratedP256KeyPair,
} from "../shared/crypto-fixtures.js";
import { hasCliFlag, parseCliFlagInt, SeededPrng } from "../shared/prng.js";
import { formatMarkdownTable, round2 } from "../shared/stats.js";
import {
  EVAL_HMAC_SECRET,
  postEvalJson,
  startEvalWorker,
  type EvalWorkerHandle,
} from "../shared/wrangler-host.js";
import { ED25519_LOW_ORDER_HEX } from "./v02-differential-cases.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const OFFLINE_VERIFIER_PATH = resolve(__dirname, "./verify-bundle-offline.js");
const VALID_ERROR_CODES = new Set<string>(BEDSTONE_ERROR_CODES);

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";

interface TrackedV02Stage {
  readonly digest: string;
  readonly stageId: string;
  readonly baseCommit: string;
  readonly targetRef: "main" | "release";
  readonly tree: FileTree;
  readonly treeDigest: string;
  readonly signedAt: number;
  readonly ttlMs?: number;
  readonly authorId: string;
  readonly issuerId?: string;
  readonly hasR2Blob: boolean;
  status: "open" | "promoted" | "superseded" | "gc";
  readonly approvalDigests: string[];
  readonly latestDecisionBySigner: Map<string, { decision: "approved" | "rejected"; signedAt: number }>;
}

interface TrackedTicket {
  readonly ticketId: string;
  lastDeltaDigest: string;
  lastSignedAt: number;
  readonly history: string[];
}

interface IssuedCertRecord {
  readonly issuerId: string;
  readonly delegateId: string;
  readonly delegatePair: GeneratedEd25519KeyPair;
  readonly cert: DelegationCertificate;
}

interface OfflineVerifyOutput {
  readonly ok: boolean;
  readonly stage?: string;
  readonly bedstoneId?: string;
  readonly artifactCount?: number;
  readonly blobCount?: number;
  readonly stateSha?: string;
  readonly checkpointVersion?: number;
  readonly checkpointDigest?: string;
  readonly permanentNonBranchCount?: number;
  readonly permanentNonBranchDigest?: string;
  readonly error?: BedstoneError;
}

export interface V02StatefulRunSummary {
  readonly runIndex: number;
  readonly runSeed: number;
  readonly stepsExecuted: number;
  readonly validAccepted: number;
  readonly delegatedAccepted: number;
  readonly emergencyRevocationsAccepted: number;
  readonly gatedPromotesAccepted: number;
  readonly gateInvariantChecks: number;
  readonly chainedTicketDeltas: number;
  readonly adversarialRejected: number;
  readonly gcCycles: number;
  readonly stagesDeletedByGc: number;
  readonly finalCheckpointVersion: number;
  readonly offlineParityChecks: number;
  readonly finalArtifactCount: number;
  readonly finalStateSha: string;
  readonly elapsedMs: number;
}

export interface V02StatefulFailure {
  readonly runIndex: number;
  readonly runSeed: number;
  readonly step: number;
  readonly action: string;
  readonly detail: string;
}

export interface V02StatefulFuzzReport {
  readonly seed: number;
  readonly runs: number;
  readonly stepsPerRun: number;
  readonly totalSteps: number;
  readonly totalValidAccepted: number;
  readonly totalDelegatedAccepted: number;
  readonly totalEmergencyRevocations: number;
  readonly totalGatedPromotes: number;
  readonly totalGateInvariantChecks: number;
  readonly totalChainedTicketDeltas: number;
  readonly totalAdversarialRejected: number;
  readonly totalOfflineParityChecks: number;
  readonly actionCounts: Record<string, number>;
  readonly adversarialBreakdown: Record<string, number>;
  readonly runSummaries: readonly V02StatefulRunSummary[];
  readonly failures: readonly V02StatefulFailure[];
  readonly elapsedMs: number;
  readonly passed: boolean;
}

function cloneJson<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

async function mustDigest(artifact: Record<string, unknown>): Promise<string> {
  const r = await digestManifest(artifact);
  if (!r.ok) throw new Error(r.error.message);
  return r.value;
}

async function exportPkcs8B64u(privateKey: CryptoKey): Promise<string> {
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
  return bytesToBase64Url(pkcs8);
}

function verifyBundleSubprocess(runtime: "node" | "bun", ndjson: string): OfflineVerifyOutput {
  const cmd = runtime === "node" ? process.execPath : "bun";
  const proc = spawnSync(cmd, [OFFLINE_VERIFIER_PATH], {
    input: ndjson,
    encoding: "utf8",
    maxBuffer: 50 * 1024 * 1024,
  });
  if (proc.status !== 0) {
    return {
      ok: false,
      stage: "spawn",
      error: { code: "InvalidManifest", message: `${runtime} exited ${proc.status}: ${proc.stderr}` },
    };
  }
  return JSON.parse(proc.stdout) as OfflineVerifyOutput;
}

async function mintToken(
  bedstoneId: string,
  scopes: readonly ("read" | "stage" | "append" | "promote")[],
  nowMs: number,
): Promise<string> {
  const res = await issueCapabilityTokenHs256(
    {
      bedstoneId,
      scopes,
      keyId: "v02-fuzzer",
      nowMs,
      ttlMs: 365 * 24 * 60 * 60 * 1000,
    },
    EVAL_HMAC_SECRET,
  );
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

async function signRawDelegation(
  issuerKey: CryptoKey,
  unsignedCert: Record<string, unknown>,
  issuerId: string,
): Promise<Record<string, unknown>> {
  const d = await computeDelegationCertDigest(unsignedCert);
  if (!d.ok) throw new Error(d.error.message);
  const s = await signEd25519(issuerKey, d.value);
  if (!s.ok) throw new Error(s.error.message);
  return {
    ...unsignedCert,
    issuer_signature: {
      algorithm: "ed25519",
      signer_id: issuerId,
      signature: s.value,
    },
  };
}

async function signRawWithDelegation(
  delegateKey: CryptoKey,
  delegation: Record<string, unknown>,
  delegateId: string,
  manifest: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const d = await mustDigest(manifest);
  const s = await signEd25519(delegateKey, d);
  if (!s.ok) throw new Error(s.error.message);
  return {
    algorithm: "delegated-ed25519",
    signer_id: delegateId,
    delegation,
    signature: s.value,
  };
}

function gateEvaluationsEqual(a: StageGateEvaluation, b: StageGateEvaluation): boolean {
  if (
    a.ready !== b.ready ||
    a.rejected !== b.rejected ||
    a.ungatedRejectionDigests.join() !== b.ungatedRejectionDigests.join() ||
    a.stageDigest !== b.stageDigest ||
    a.targetRef !== b.targetRef ||
    a.missingScopes.length !== b.missingScopes.length ||
    a.gates.length !== b.gates.length
  ) {
    return false;
  }
  for (let i = 0; i < a.missingScopes.length; i++) {
    if (a.missingScopes[i] !== b.missingScopes[i]) return false;
  }
  for (let i = 0; i < a.gates.length; i++) {
    const ga = a.gates[i]!;
    const gb = b.gates[i]!;
    if (
      ga.scope !== gb.scope ||
      ga.required !== gb.required ||
      ga.achieved !== gb.achieved ||
      ga.satisfied !== gb.satisfied ||
      ga.approvals.length !== gb.approvals.length
    ) {
      return false;
    }
  }
  return true;
}

export async function runV02StatefulFuzz(opts?: {
  readonly seed?: number;
  readonly runs?: number;
  readonly steps?: number;
  readonly checkpointEvery?: number;
  readonly worker?: EvalWorkerHandle;
}): Promise<V02StatefulFuzzReport> {
  const t0 = performance.now();
  const seed = opts?.seed ?? 2026;
  const runs = opts?.runs ?? 3;
  const steps = opts?.steps ?? 50;
  const checkpointEvery = opts?.checkpointEvery ?? 15;

  const ownWorker = opts?.worker === undefined;
  const worker = opts?.worker ?? (await startEvalWorker({ requireTokens: true }));

  const failures: V02StatefulFailure[] = [];
  const runSummaries: V02StatefulRunSummary[] = [];
  const actionCounts: Record<string, number> = {};
  const adversarialBreakdown: Record<string, number> = {};

  let totalSteps = 0;
  let totalValidAccepted = 0;
  let totalDelegatedAccepted = 0;
  let totalEmergencyRevocations = 0;
  let totalGatedPromotes = 0;
  let totalGateInvariantChecks = 0;
  let totalChainedTicketDeltas = 0;
  let totalAdversarialRejected = 0;
  let totalOfflineParityChecks = 0;

  try {
    for (let runIndex = 0; runIndex < runs; runIndex++) {
      const runStart = performance.now();
      const runSeed = (seed + runIndex * 10_429) >>> 0;
      const prng = new SeededPrng(runSeed);
      const repoKey = `fuzz-v02-${runSeed}-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;

      const recordFail = (step: number, action: string, detail: string) => {
        failures.push({ runIndex, runSeed, step, action, detail });
      };

      // Generate actor keypairs
      const promoter1 = await generateP256KeyPair();
      const promoter2 = await generateP256KeyPair();
      const steward1 = await generateEd25519KeyPair();
      const steward2 = await generateEd25519KeyPair();
      const issuer1 = await generateEd25519KeyPair();
      const issuer2 = await generateEd25519KeyPair();
      const issuerWa = await generateP256KeyPair();
      let approverEd1 = await generateEd25519KeyPair();
      const approverEd2 = await generateEd25519KeyPair();
      const approverSync1 = await generateP256KeyPair();
      const approverSync2 = await generateP256KeyPair();
      const approverHw1 = await generateP256KeyPair();
      const approverHw2 = await generateP256KeyPair();
      const executor1 = await generateEd25519KeyPair();
      const observer1 = await generateEd25519KeyPair();
      const hostCp1 = await generateEd25519KeyPair();
      const hostCp2 = await generateEd25519KeyPair();
      const hostCp1Pkcs8 = await exportPkcs8B64u(hostCp1.privateKey);

      const disposableSigners = new Map<string, GeneratedEd25519KeyPair>();

      // Start ahead of real wall clock so BedstoneDO's scheduled setAlarm() never fires asynchronously mid-step
      let simNow = Date.now() + 3_600_000 + runIndex * 10_000_000;
      const advanceClock = (ms: number) => {
        simNow += ms;
      };

      const initFiles: Record<string, string | Uint8Array> = {
        "README.md": `# Bedstone v0.2 Stateful Fuzz Run ${runIndex + 1} (seed ${runSeed})\n`,
        "work/app.ts": "export const version = 0;\n",
        "work/sub/mod.ts": "export const sub = 0;\n",
        "docs/spec.md": "# Spec v0\n",
        "secret/protected.txt": "do-not-touch-via-delegation\n",
      };
      const initTree = await makeTreeWithBlobs(initFiles);
      const localBlobStore = createMemoryBlobStore();
      for (const [sha, bytes] of Object.entries(initTree.blobs)) {
        await localBlobStore.put(sha, bytes);
      }

      let currentPolicy: Policy = {
        signers: {
          promoter1: {
            id: "promoter1",
            algorithm: "webauthn-es256",
            public_key: promoter1.publicKeyJwk,
            roles: ["promoter", "steward", "approver", "contributor"],
            approvalScopes: ["release-signoff", "security-review", "code-review"],
          },
          promoter2: {
            id: "promoter2",
            algorithm: "webauthn-es256",
            public_key: promoter2.publicKeyJwk,
            roles: ["promoter", "steward", "approver"],
            approvalScopes: ["release-signoff", "security-review"],
          },
          steward1: {
            id: "steward1",
            algorithm: "ed25519",
            public_key: steward1.publicKeyBase64Url,
            roles: ["steward", "contributor"],
          },
          steward2: {
            id: "steward2",
            algorithm: "ed25519",
            public_key: steward2.publicKeyBase64Url,
            roles: ["steward"],
          },
          issuer1: {
            id: "issuer1",
            algorithm: "ed25519",
            public_key: issuer1.publicKeyBase64Url,
            roles: ["stage", "contributor", "observer", "approver"],
            approvalScopes: ["code-review"],
            delegation: {
              allowedKinds: ["stage", "ticket_delta", "note", "alert"],
              maxTtlMs: 300_000,
              allowedPathPrefixes: ["work/", "docs/"],
              allowedTargetRefs: ["main", "release"],
            },
          },
          issuer2: {
            id: "issuer2",
            algorithm: "ed25519",
            public_key: issuer2.publicKeyBase64Url,
            roles: ["stage", "contributor"],
            delegation: {
              allowedKinds: ["stage", "ticket_delta", "note", "alert"],
              maxTtlMs: 180_000,
              allowedPathPrefixes: ["work/sub/"],
              allowedTargetRefs: ["main", "release"],
            },
          },
          "issuer-wa": {
            id: "issuer-wa",
            algorithm: "webauthn-es256",
            public_key: issuerWa.publicKeyJwk,
            roles: ["stage", "approver"],
            approvalScopes: ["security-review"],
            delegation: {
              allowedKinds: ["stage", "note"],
              maxTtlMs: 240_000,
              allowedPathPrefixes: ["work/"],
              allowedTargetRefs: ["main"],
            },
          },
          "approver-ed-1": {
            id: "approver-ed-1",
            algorithm: "ed25519",
            public_key: approverEd1.publicKeyBase64Url,
            roles: ["approver"],
            approvalScopes: ["code-review"],
          },
          "approver-ed-2": {
            id: "approver-ed-2",
            algorithm: "ed25519",
            public_key: approverEd2.publicKeyBase64Url,
            roles: ["approver"],
            approvalScopes: ["code-review"],
          },
          "approver-sync-1": {
            id: "approver-sync-1",
            algorithm: "webauthn-es256",
            public_key: approverSync1.publicKeyJwk,
            roles: ["approver"],
            approvalScopes: ["security-review", "release-signoff"],
          },
          "approver-sync-2": {
            id: "approver-sync-2",
            algorithm: "webauthn-es256",
            public_key: approverSync2.publicKeyJwk,
            roles: ["approver"],
            approvalScopes: ["security-review"],
          },
          "approver-hw-1": {
            id: "approver-hw-1",
            algorithm: "webauthn-es256",
            public_key: approverHw1.publicKeyJwk,
            roles: ["approver"],
            approvalScopes: ["release-signoff", "security-review"],
          },
          "approver-hw-2": {
            id: "approver-hw-2",
            algorithm: "webauthn-es25519" as unknown as "webauthn-es256",
            public_key: approverHw2.publicKeyJwk,
            roles: ["approver"],
            approvalScopes: ["release-signoff"],
          },
          executor1: {
            id: "executor1",
            algorithm: "ed25519",
            public_key: executor1.publicKeyBase64Url,
            roles: ["contributor"],
          },
          observer1: {
            id: "observer1",
            algorithm: "ed25519",
            public_key: observer1.publicKeyBase64Url,
            roles: ["observer"],
          },
          "host-cp-1": {
            id: "host-cp-1",
            algorithm: "ed25519",
            public_key: hostCp1.publicKeyBase64Url,
            roles: ["observer"],
          },
          "host-cp-2": {
            id: "host-cp-2",
            algorithm: "ed25519",
            public_key: hostCp2.publicKeyBase64Url,
            roles: ["observer"],
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
        policyQuorum: { k: 2, roles: ["promoter"] },
        emergencyRevocation: { k: 1, roles: ["steward"] },
        protectedRefs: ["main", "release", "policy"],
        approvalGates: [
          {
            scope: "code-review",
            k: 1,
            roles: ["approver", "promoter"],
            refs: ["main", "release"],
            requireWebAuthn: false,
            distinctFromAuthor: true,
          },
          {
            scope: "security-review",
            k: 1,
            roles: ["approver", "promoter"],
            refs: ["main", "release"],
            requireWebAuthn: true,
            deviceBoundOnly: false,
            distinctFromAuthor: true,
          },
          {
            scope: "release-signoff",
            k: 1,
            roles: ["approver", "promoter"],
            refs: ["release"],
            requireWebAuthn: true,
            deviceBoundOnly: true,
            distinctFromAuthor: true,
          },
        ],
        approvalGateExecutorRoles: ["contributor"],
        checkpointPolicy: {
          signerIds: ["host-cp-1", "host-cp-2"],
          k: 1,
        },
      };
      // Fix typo on approver-hw-2 algorithm
      currentPolicy = {
        ...currentPolicy,
        signers: {
          ...currentPolicy.signers,
          "approver-hw-2": {
            id: "approver-hw-2",
            algorithm: "webauthn-es256",
            public_key: approverHw2.publicKeyJwk,
            roles: ["approver"],
            approvalScopes: ["release-signoff"],
          },
        },
      };

      // Configure host checkpoint signer on BedstoneDO BEFORE inception
      await postEvalJson(worker, "/eval/do-rpc", {
        repoKey,
        action: "setCheckpointSigner",
        checkpointSigner: { signerId: "host-cp-1", privateKey: hostCp1Pkcs8 },
      });

      const incUnsigned: InceptionManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "inception",
        signed_at: simNow,
        rp_id: RP_ID,
        allowed_origins: [ORIGIN],
        policy: currentPolicy,
        initial_tree: initTree.tree,
        tree_digest: initTree.treeDigest,
      };
      const incArtifact: SignedArtifact = {
        ...incUnsigned,
        signatures: [
          await signArtifactWebAuthn(promoter1.privateKey, incUnsigned, {
            rpId: RP_ID,
            signerId: "promoter1",
            origin: ORIGIN,
            be: false,
          }),
          await signArtifactWebAuthn(promoter2.privateKey, incUnsigned, {
            rpId: RP_ID,
            signerId: "promoter2",
            origin: ORIGIN,
            be: false,
          }),
        ],
      };
      const incDigest = await mustDigest(incArtifact as unknown as Record<string, unknown>);
      const bedstoneId = formatBedstoneId(incDigest);
      const token = await mintToken(
        bedstoneId,
        ["read", "stage", "append", "promote"],
        simNow,
      );

      const incRpc = await postEvalJson<Result<{ digest: string; seq: number }, BedstoneError>>(
        worker,
        "/eval/do-rpc",
        {
          repoKey,
          action: "inception",
          artifact: incArtifact,
          blobs: encodeBlobMapBase64Url(initTree.blobs),
          token,
          nowMs: simNow,
        },
      );
      if (!incRpc.data.ok) {
        recordFail(0, "inception", `Inception rejected: ${incRpc.data.error.code} ${incRpc.data.error.message}`);
        continue;
      }

      // Maintain shadow local VerifiedRepoState for 100% core vs DO parity
      const initLocal = await verifyArtifact(
        { artifact: incArtifact },
        { ports: { blobs: localBlobStore, clock: { now: () => simNow } }, mode: "live", verifyBlobs: true },
      );
      if (!initLocal.ok) {
        recordFail(0, "inception_local", `Local verifyArtifact failed: ${initLocal.error.code}`);
        continue;
      }
      let localState: VerifiedRepoState = initLocal.value.state;

      const refs: Record<string, string> = { main: incDigest, policy: incDigest };
      const refTrees: Record<string, Record<string, string | Uint8Array>> = {
        main: { ...initFiles },
        release: { ...initFiles },
      };
      let activePolicyDigest = incDigest;
      const stages: TrackedV02Stage[] = [];
      const tickets = new Map<string, TrackedTicket>();
      const openAlerts: string[] = [];
      const issuedCerts: IssuedCertRecord[] = [];
      const checkpointHistory: Array<{ version: number; digest: string; checkpoint: SignedCheckpoint; pin: PinnedCheckpoint }> = [];

      // Fetch and verify initial v1 checkpoint
      const checkAndAdvanceCheckpoint = async (
        step: number,
        label: string,
        expectVersionIncrement: boolean,
      ): Promise<void> => {
        const cpRpc = await postEvalJson<
          Result<{ bedstoneId: string; digest: string; checkpoint: SignedCheckpoint }, BedstoneError>
        >(worker, "/eval/do-rpc", {
          repoKey,
          action: "getCheckpoint",
          token,
          nowMs: simNow,
        });
        if (!cpRpc.data.ok) {
          recordFail(step, label, `getCheckpoint failed: ${cpRpc.data.error.code} ${cpRpc.data.error.message}`);
          return;
        }
        const { digest: cpDigest, checkpoint } = cpRpc.data.value;
        const prev = checkpointHistory[checkpointHistory.length - 1];
        if (prev !== undefined) {
          if (expectVersionIncrement && checkpoint.checkpoint_version !== prev.version + 1) {
            recordFail(
              step,
              label,
              `Expected checkpoint_version ${prev.version + 1}, got ${checkpoint.checkpoint_version}`,
            );
            return;
          }
          if (!expectVersionIncrement && checkpoint.checkpoint_version < prev.version) {
            recordFail(
              step,
              label,
              `Checkpoint version regressed from ${prev.version} to ${checkpoint.checkpoint_version}`,
            );
            return;
          }
        }
        const pin: PinnedCheckpoint | undefined = prev?.pin;
        const ver = await verifyCheckpoint(
          { checkpoint, state: localState, ...(pin ? { pinnedCheckpoint: pin } : {}) },
          { mode: "offline" },
        );
        if (!ver.ok) {
          recordFail(step, label, `verifyCheckpoint failed: ${ver.error.code} ${ver.error.message}`);
          return;
        }
        if (ver.value.checkpointDigest !== cpDigest) {
          recordFail(step, label, `checkpoint digest mismatch DO=${cpDigest} vs core=${ver.value.checkpointDigest}`);
          return;
        }
        if (!prev || checkpoint.checkpoint_version > prev.version) {
          checkpointHistory.push({
            version: checkpoint.checkpoint_version,
            digest: cpDigest,
            checkpoint,
            pin: ver.value.nextPin,
          });
        }
      };

      await checkAndAdvanceCheckpoint(0, "inception_checkpoint", false);

      let validAccepted = 1;
      let delegatedAccepted = 0;
      let emergencyRevocationsAccepted = 0;
      let gatedPromotesAccepted = 0;
      let gateInvariantChecks = 0;
      let chainedTicketDeltas = 0;
      let adversarialRejected = 0;
      let gcCycles = 0;
      let stagesDeletedByGc = 0;
      let offlineParityChecks = 0;
      let lastStateSha = "";
      let lastArtifactCount = 1;

      const submitValid = async (
        step: number,
        action: string,
        artifact: SignedArtifact,
        blobs?: Record<string, Uint8Array>,
        isPermanent = true,
      ): Promise<string | null> => {
        if (blobs) {
          for (const [sha, bytes] of Object.entries(blobs)) {
            await localBlobStore.put(sha, bytes);
          }
        }
        const rpc = await postEvalJson<Result<{ digest: string; seq: number }, BedstoneError>>(
          worker,
          "/eval/do-rpc",
          {
            repoKey,
            action: "submitArtifact",
            artifact,
            blobs: blobs ? encodeBlobMapBase64Url(blobs) : undefined,
            token,
            nowMs: simNow,
            enforceClockWindow: true,
            requireActivePolicyHead: true,
          },
        );
        if (!rpc.data.ok) {
          recordFail(step, action, `Expected valid artifact to be accepted, got ${rpc.data.error.code}: ${rpc.data.error.message}`);
          return null;
        }
        const localRes = await verifyArtifact(
          { artifact, state: localState },
          {
            ports: { blobs: localBlobStore, clock: { now: () => simNow } },
            mode: "live",
            verifyBlobs: true,
          },
        );
        if (!localRes.ok) {
          recordFail(step, action, `DO accepted but core verifyArtifact rejected: ${localRes.error.code} ${localRes.error.message}`);
          return null;
        }
        localState = localRes.value.state;
        validAccepted++;
        await checkAndAdvanceCheckpoint(step, `${action}_cp`, isPermanent);
        return rpc.data.value.digest;
      };

      const submitAdversarial = async (
        step: number,
        attackName: string,
        artifact: unknown,
        blobs?: Record<string, Uint8Array>,
        allowedCodes?: readonly string[],
      ): Promise<void> => {
        adversarialBreakdown[attackName] = (adversarialBreakdown[attackName] ?? 0) + 1;
        const rpc = await postEvalJson<Result<{ digest: string }, BedstoneError>>(
          worker,
          "/eval/do-rpc",
          {
            repoKey,
            action: "submitArtifact",
            artifact,
            blobs: blobs ? encodeBlobMapBase64Url(blobs) : undefined,
            token,
            nowMs: simNow,
            enforceClockWindow: true,
            requireActivePolicyHead: true,
          },
        );
        if (rpc.data.ok) {
          recordFail(step, `adv:${attackName}`, `ADVERSARIAL ARTIFACT ACCEPTED! digest=${rpc.data.value.digest}`);
          return;
        }
        if (!VALID_ERROR_CODES.has(rpc.data.error.code)) {
          recordFail(step, `adv:${attackName}`, `Non-BedstoneError code: ${rpc.data.error.code}`);
          return;
        }
        if (allowedCodes && !allowedCodes.includes(rpc.data.error.code)) {
          recordFail(
            step,
            `adv:${attackName}`,
            `Expected error code in [${allowedCodes.join(",")}], got ${rpc.data.error.code}: ${rpc.data.error.message}`,
          );
          return;
        }
        adversarialRejected++;
      };

      const runFullParityCheckpoint = async (step: number, label: string): Promise<void> => {
        const rebuildRpc = await postEvalJson<
          Result<
            {
              bedstoneId: string;
              artifactCount: number;
              divergenceDetected: boolean;
              divergentFields: readonly string[];
              stateSha: string | null;
            },
            BedstoneError
          >
        >(worker, "/eval/do-rpc", {
          repoKey,
          action: "verifyAndRebuild",
          token,
          nowMs: simNow,
        });
        if (!rebuildRpc.data.ok) {
          recordFail(step, label, `verifyAndRebuild failed: ${rebuildRpc.data.error.code} ${rebuildRpc.data.error.message}`);
          return;
        }
        if (rebuildRpc.data.value.divergenceDetected) {
          recordFail(step, label, `Projection divergence detected: ${rebuildRpc.data.value.divergentFields.join(", ")}`);
          return;
        }
        const doStateSha = rebuildRpc.data.value.stateSha ?? "";
        lastStateSha = doStateSha;
        lastArtifactCount = rebuildRpc.data.value.artifactCount;

        const bundleRpc = await postEvalJson<
          Result<{ ndjson: string; artifactCount: number; checkpointVersion?: number; checkpointDigest?: string }, BedstoneError>
        >(worker, "/eval/do-rpc", {
          repoKey,
          action: "exportBundle",
          token,
          nowMs: simNow,
        });
        if (!bundleRpc.data.ok) {
          recordFail(step, label, `exportBundle failed: ${bundleRpc.data.error.code}`);
          return;
        }

        // Resync localState from exported bundle (essential after gcStages deleted unpromoted stages)
        const decRes = await decodeBundle(utf8Encode(bundleRpc.data.value.ndjson));
        if (!decRes.ok) {
          recordFail(step, label, `decodeBundle failed: ${decRes.error.code} ${decRes.error.message}`);
          return;
        }
        const verLocal = await verifyRepository(
          {
            expectedBedstoneId: decRes.value.bedstoneId,
            artifacts: decRes.value.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
          },
          { ports: { blobs: decRes.value.blobStore }, mode: "offline", verifyBlobs: true },
        );
        if (!verLocal.ok) {
          recordFail(step, label, `local bundle verifyRepository failed: ${verLocal.error.code} ${verLocal.error.message}`);
          return;
        }
        localState = verLocal.value;

        const nodeVer = verifyBundleSubprocess("node", bundleRpc.data.value.ndjson);
        const bunVer = verifyBundleSubprocess("bun", bundleRpc.data.value.ndjson);
        if (!nodeVer.ok || !bunVer.ok) {
          recordFail(
            step,
            label,
            `Offline verify failed: node=${JSON.stringify(nodeVer)} bun=${JSON.stringify(bunVer)}`,
          );
          return;
        }
        const latestCp = checkpointHistory[checkpointHistory.length - 1];
        if (
          nodeVer.stateSha !== doStateSha ||
          bunVer.stateSha !== doStateSha ||
          nodeVer.checkpointVersion !== bunVer.checkpointVersion ||
          nodeVer.checkpointDigest !== bunVer.checkpointDigest ||
          (latestCp && nodeVer.checkpointVersion !== latestCp.version) ||
          (latestCp && nodeVer.checkpointDigest !== latestCp.digest)
        ) {
          recordFail(
            step,
            label,
            `3-runtime parity mismatch: do=${doStateSha} node=${nodeVer.stateSha} (cp v${nodeVer.checkpointVersion}) bun=${bunVer.stateSha} (cp v${bunVer.checkpointVersion}) expectedCp=v${latestCp?.version}`,
          );
          return;
        }
        offlineParityChecks++;
      };

      const isActive = (id: string): boolean => {
        const s = currentPolicy.signers[id];
        return s !== undefined && s.revoked !== true;
      };

      /** RES-12: a no-TTL stage is collectable once its signer, or its issuer when delegated, is revoked or removed. */
      const isOrphanedByRevocation = (stg: TrackedV02Stage): boolean => {
        if (stg.ttlMs !== undefined) return false;
        const signer = currentPolicy.signers[stg.issuerId ?? stg.authorId];
        return (
          signer === undefined ||
          signer.revoked === true ||
          (signer.revokedAt !== undefined && simNow >= signer.revokedAt)
        );
      };

      const issueCertForActiveIssuer = async (
        allowedKinds: readonly DelegatableArtifactKind[],
        targetRef?: "main" | "release",
      ): Promise<IssuedCertRecord | null> => {
        const candidates: Array<"issuer1" | "issuer2" | "issuer-wa"> = [];
        if (isActive("issuer1")) candidates.push("issuer1");
        if (isActive("issuer2")) candidates.push("issuer2");
        if (
          isActive("issuer-wa") &&
          allowedKinds.every((k) => k === "stage" || k === "note") &&
          (targetRef === undefined || targetRef === "main")
        ) {
          candidates.push("issuer-wa");
        }
        if (candidates.length === 0) return null;
        const issuerId = prng.pick(candidates);
        const delegatePair = await generateEd25519KeyPair();
        const delegateId = prng.ident("del-", 6);
        const issuerAuth = currentPolicy.signers[issuerId]!.delegation!;
        const ttl = prng.range(30_000, issuerAuth.maxTtlMs);
        const prefixes =
          issuerId === "issuer2"
            ? ["work/sub/"]
            : issuerId === "issuer-wa"
              ? ["work/"]
              : prng.bool(0.5)
                ? ["work/"]
                : ["work/", "docs/"];
        const targetRefs =
          issuerId === "issuer-wa"
            ? ["main"]
            : targetRef
              ? [targetRef]
              : ["main", "release"];

        const unsignedCert: DelegationCertificateUnsigned = {
          format: FORMAT_VERSION,
          type: "delegation_cert",
          bedstone_id: bedstoneId,
          issuer_id: issuerId,
          policy_ref: activePolicyDigest,
          delegate_id: delegateId,
          delegate_algorithm: "ed25519",
          delegate_public_key: prng.bool(0.5) ? delegatePair.publicKeyBase64Url : delegatePair.publicKeyJwk,
          allowed_kinds: allowedKinds,
          allowed_path_prefixes: prefixes,
          allowed_target_refs: targetRefs,
          issued_at: simNow,
          not_before: simNow,
          not_after: simNow + ttl,
          claims: { run: String(runIndex), actor: delegateId },
        };

        let cert: DelegationCertificate;
        if (issuerId === "issuer-wa") {
          const cd = await computeDelegationCertDigest(unsignedCert);
          if (!cd.ok) throw new Error(cd.error.message);
          const waSig = await signDigestWebAuthn(issuerWa.privateKey, cd.value, {
            rpId: RP_ID,
            signerId: "issuer-wa",
            origin: ORIGIN,
            be: true,
          });
          cert = { ...unsignedCert, issuer_signature: waSig };
        } else {
          const key = issuerId === "issuer1" ? issuer1.privateKey : issuer2.privateKey;
          const signed = await signDelegationCertificate(key, unsignedCert);
          if (!signed.ok) throw new Error(signed.error.message);
          cert = signed.value;
        }
        const rec: IssuedCertRecord = { issuerId, delegateId, delegatePair, cert };
        issuedCerts.push(rec);
        return rec;
      };

      // ── Step Loop ──
      for (let step = 1; step <= steps; step++) {
        totalSteps++;
        advanceClock(prng.range(500, 3_000));

        const action = prng.weighted([
          { weight: 12, value: "delegated_stage" },
          { weight: 9, value: "delegated_non_branch" },
          { weight: 7, value: "direct_stage" },
          { weight: 28, value: "approval" },
          { weight: 18, value: "gate_eval_and_promote" },
          { weight: 9, value: "chained_ticket_delta" },
          { weight: 4, value: "concurrent_ticket_cas" },
          { weight: 5, value: "permanent_non_branch" },
          { weight: 6, value: "emergency_revocation" },
          { weight: 5, value: "policy_quorum_update" },
          { weight: 6, value: "gc_and_verify" },
          { weight: 24, value: "adversarial_attack" },
        ]);
        actionCounts[action] = (actionCounts[action] ?? 0) + 1;

        if (action === "delegated_stage") {
          const targetRef: "main" | "release" = prng.bool(0.55) ? "main" : "release";
          const certRec = await issueCertForActiveIssuer(["stage"], targetRef);
          if (!certRec) continue;
          const baseCommit = refs[targetRef] ?? refs["main"]!;
          const baseTreeFiles = refs[targetRef] !== undefined ? refTrees[targetRef]! : refTrees["main"]!;
          const filesCopy: Record<string, string | Uint8Array> = { ...baseTreeFiles };
          const prefix = certRec.cert.allowed_path_prefixes![0]!;
          const useR2 = prng.bool(0.15);
          const filePath = `${prefix}f-${step}-${prng.ident("x", 4)}.txt`;
          filesCopy[filePath] = useR2
            ? makeLargeTextBlob(`v02-s${step}`, 66 * 1024)
            : `delegated content step=${step} seed=${runSeed}\n`;
          const treeRes = await makeTreeWithBlobs(filesCopy);
          const ttlMs = prng.bool(0.55) ? (prng.bool(0.4) ? prng.range(4_000, 9_000) : prng.range(25_000, 60_000)) : undefined;
          const unsigned: StageManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "stage",
            bedstone_id: bedstoneId,
            policy_ref: activePolicyDigest,
            stage_id: `stg-del-${step}`,
            base_commit: baseCommit,
            parents: [baseCommit],
            signed_at: simNow,
            tree: treeRes.tree,
            tree_digest: treeRes.treeDigest,
            summary: `delegated stage step ${step}`,
            target_ref: targetRef,
            ...(ttlMs !== undefined ? { ttl_ms: ttlMs } : {}),
          };
          const sig = await signArtifactWithDelegation(certRec.delegatePair.privateKey, certRec.cert, unsigned);
          if (!sig.ok) {
            recordFail(step, action, `signArtifactWithDelegation failed: ${sig.error.message}`);
            continue;
          }
          const digest = await submitValid(step, action, { ...unsigned, signatures: [sig.value] }, treeRes.blobs, false);
          if (digest) {
            delegatedAccepted++;
            stages.push({
              digest,
              stageId: unsigned.stage_id,
              baseCommit,
              targetRef,
              tree: treeRes.tree,
              treeDigest: treeRes.treeDigest,
              signedAt: simNow,
              ttlMs,
              authorId: certRec.delegateId,
              issuerId: certRec.issuerId,
              hasR2Blob: useR2,
              status: "open",
              approvalDigests: [],
              latestDecisionBySigner: new Map(),
            });
          }
        } else if (action === "delegated_non_branch") {
          const kind = prng.pick<DelegatableArtifactKind>(["ticket_delta", "note", "alert"]);
          const certRec = await issueCertForActiveIssuer([kind]);
          if (!certRec) continue;
          let unsigned: TicketDeltaManifestUnsigned | NoteManifestUnsigned | AlertManifestUnsigned;
          let ticketIdForUpdate: string | undefined;
          if (kind === "ticket_delta") {
            const tid = prng.pick(["T-1", "T-2", "T-3"]);
            ticketIdForUpdate = tid;
            const existing = tickets.get(tid);
            unsigned = {
              format: FORMAT_VERSION,
              kind: "ticket_delta",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [existing ? existing.lastDeltaDigest : activePolicyDigest],
              signed_at: simNow,
              ticket_id: tid,
              ...(existing ? { prev_ticket_delta: existing.lastDeltaDigest } : { title: `Ticket ${tid}` }),
              status: prng.pick<TicketStatus>(["open", "in_progress", "blocked", "resolved"]),
              comment: `delegated delta step ${step}`,
            };
          } else if (kind === "note") {
            unsigned = {
              format: FORMAT_VERSION,
              kind: "note",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              body: `delegated note step ${step}`,
              tags: ["v02", "delegated"],
            };
          } else {
            unsigned = {
              format: FORMAT_VERSION,
              kind: "alert",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              severity: prng.pick<AlertSeverity>(["info", "low", "medium", "high"]),
              code: `DEL_${step}`,
              message: `delegated alert step ${step}`,
              target_digests: [refs["main"]!],
            };
          }
          const sig = await signArtifactWithDelegation(certRec.delegatePair.privateKey, certRec.cert, unsigned);
          if (!sig.ok) {
            recordFail(step, action, `signArtifactWithDelegation failed: ${sig.error.message}`);
            continue;
          }
          const digest = await submitValid(step, action, { ...unsigned, signatures: [sig.value] }, undefined, true);
          if (digest) {
            delegatedAccepted++;
            if (ticketIdForUpdate) {
              const prevT = tickets.get(ticketIdForUpdate);
              if (prevT) {
                prevT.lastDeltaDigest = digest;
                prevT.lastSignedAt = simNow;
                prevT.history.push(digest);
                chainedTicketDeltas++;
              } else {
                tickets.set(ticketIdForUpdate, {
                  ticketId: ticketIdForUpdate,
                  lastDeltaDigest: digest,
                  lastSignedAt: simNow,
                  history: [digest],
                });
              }
            } else if (kind === "alert") {
              openAlerts.push(digest);
            }
          }
        } else if (action === "direct_stage") {
          const targetRef: "main" | "release" = prng.bool(0.5) ? "main" : "release";
          const baseCommit = refs[targetRef] ?? refs["main"]!;
          const baseTreeFiles = refs[targetRef] !== undefined ? refTrees[targetRef]! : refTrees["main"]!;
          const filesCopy: Record<string, string | Uint8Array> = { ...baseTreeFiles };
          filesCopy[`work/direct-${step}.txt`] = `direct stage step=${step}\n`;
          const treeRes = await makeTreeWithBlobs(filesCopy);
          const ttlMs = prng.bool(0.5) ? (prng.bool(0.4) ? prng.range(4_000, 9_000) : prng.range(25_000, 60_000)) : undefined;
          const unsigned: StageManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "stage",
            bedstone_id: bedstoneId,
            policy_ref: activePolicyDigest,
            stage_id: `stg-dir-${step}`,
            base_commit: baseCommit,
            parents: [baseCommit],
            signed_at: simNow,
            tree: treeRes.tree,
            tree_digest: treeRes.treeDigest,
            summary: `direct stage step ${step}`,
            target_ref: targetRef,
            ...(ttlMs !== undefined ? { ttl_ms: ttlMs } : {}),
          };
          const sig = await mustSignEd25519(executor1, "executor1", unsigned);
          const digest = await submitValid(step, action, { ...unsigned, signatures: [sig] }, treeRes.blobs, false);
          if (digest) {
            stages.push({
              digest,
              stageId: unsigned.stage_id,
              baseCommit,
              targetRef,
              tree: treeRes.tree,
              treeDigest: treeRes.treeDigest,
              signedAt: simNow,
              ttlMs,
              authorId: "executor1",
              hasR2Blob: false,
              status: "open",
              approvalDigests: [],
              latestDecisionBySigner: new Map(),
            });
          }
        } else if (action === "approval") {
          const open = stages.filter((s) => s.status === "open");
          if (open.length === 0) continue;
          // Prefer fast-forwardable open stages so we frequently drive stages across all gates to ready:true
          const ffOpen = open.filter((s) => {
            const curHead = refs[s.targetRef];
            return curHead === undefined || curHead === s.baseCommit;
          });
          let stg: TrackedV02Stage;
          if (ffOpen.length > 0 && prng.bool(0.85)) {
            // Focus on an open fast-forwardable stage with the fewest remaining missing scopes (but > 0) so stages regularly reach ready:true!
            const scored = ffOpen.map((s) => {
              const ev = evaluateStageGates(localState, s.digest, s.targetRef, simNow);
              return { s, missing: ev.ok ? ev.value.missingScopes.length : 99 };
            });
            const needsMore = scored.filter((x) => x.missing > 0).sort((a, b) => a.missing - b.missing);
            stg = needsMore.length > 0 ? needsMore[0]!.s : prng.pick(ffOpen);
          } else {
            stg = prng.pick(open);
          }
          const curEval = evaluateStageGates(localState, stg.digest, stg.targetRef, simNow);
          const missing = curEval.ok ? curEval.value.missingScopes : [];
          // Pick an active approver (Ed25519, WebAuthn BE=1, or WebAuthn BE=0)
          const approverPool: Array<{
            id: string;
            kind: "ed" | "wa-be1" | "wa-be0";
            scope: string | undefined;
            edPair?: GeneratedEd25519KeyPair;
            p256Pair?: GeneratedP256KeyPair;
          }> = [];
          const wantScope = missing.length > 0 && prng.bool(0.75) ? prng.pick(missing) : undefined;
          if ((!wantScope || wantScope === "code-review") && isActive("approver-ed-1")) {
            approverPool.push({ id: "approver-ed-1", kind: "ed", scope: "code-review", edPair: approverEd1 });
          }
          if ((!wantScope || wantScope === "code-review") && isActive("approver-ed-2")) {
            approverPool.push({ id: "approver-ed-2", kind: "ed", scope: "code-review", edPair: approverEd2 });
          }
          if ((!wantScope || wantScope === "security-review" || wantScope === "release-signoff") && isActive("approver-sync-1")) {
            approverPool.push({
              id: "approver-sync-1",
              kind: "wa-be1",
              scope: wantScope === "release-signoff" && prng.bool(0.35) ? "release-signoff" : "security-review",
              p256Pair: approverSync1,
            });
          }
          if ((!wantScope || wantScope === "release-signoff" || wantScope === "security-review") && isActive("approver-hw-1")) {
            approverPool.push({
              id: "approver-hw-1",
              kind: "wa-be0",
              scope: wantScope === "security-review" ? "security-review" : stg.targetRef === "release" ? "release-signoff" : "security-review",
              p256Pair: approverHw1,
            });
          }
          if (isActive("issuer1") && (!wantScope || wantScope === "code-review") && prng.bool(0.2)) {
            approverPool.push({ id: "issuer1", kind: "ed", scope: "code-review", edPair: issuer1 });
          }
          if (approverPool.length === 0) continue;
          const chosen = prng.pick(approverPool);
          const prevDec = stg.latestDecisionBySigner.get(chosen.id);
          // Exercise approved -> rejected -> re-approved (latest-decision-wins)
          let decision: "approved" | "rejected";
          if (prevDec?.decision === "rejected") {
            decision = "approved"; // re-approve!
          } else if (prevDec?.decision === "approved" && prng.bool(0.25)) {
            decision = "rejected";
          } else {
            decision = prng.bool(0.86) ? "approved" : "rejected";
          }
          const scope = decision === "rejected" && prng.bool(0.25) ? undefined : chosen.scope;

          const unsigned: ApprovalManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "approval",
            bedstone_id: bedstoneId,
            policy_ref: activePolicyDigest,
            parents: [activePolicyDigest],
            signed_at: simNow,
            target_digest: stg.digest,
            decision,
            ...(scope !== undefined ? { scope } : {}),
            comment: `${decision} at step ${step}`,
          };
          const sig =
            chosen.kind === "ed"
              ? await mustSignEd25519(chosen.edPair!, chosen.id, unsigned)
              : await signArtifactWebAuthn(chosen.p256Pair!.privateKey, unsigned, {
                  rpId: RP_ID,
                  signerId: chosen.id,
                  origin: ORIGIN,
                  be: chosen.kind === "wa-be1",
                });
          const digest = await submitValid(step, action, { ...unsigned, signatures: [sig] }, undefined, true);
          if (digest) {
            if (decision === "approved") {
              stg.approvalDigests.push(digest);
            }
            stg.latestDecisionBySigner.set(chosen.id, { decision, signedAt: simNow });
          }
        } else if (action === "gate_eval_and_promote") {
          const ffOpen = stages.filter((s) => {
            if (s.status !== "open") return false;
            const curHead = refs[s.targetRef];
            return curHead === undefined || curHead === s.baseCommit;
          });
          if (ffOpen.length === 0) continue;
          const readyCandidates = ffOpen.filter((s) => {
            const ev = evaluateStageGates(localState, s.digest, s.targetRef, simNow);
            return ev.ok && ev.value.ready;
          });
          const stg =
            readyCandidates.length > 0 && prng.bool(0.75)
              ? prng.pick(readyCandidates)
              : prng.pick(ffOpen);

          // 1. Compare BedstoneDO.getStageGates() vs pure @bedstone/core evaluateStageGates()
          const doGatesRpc = await postEvalJson<Result<StageGateEvaluation, BedstoneError>>(
            worker,
            "/eval/do-rpc",
            {
              repoKey,
              action: "getStageGates",
              stageDigest: stg.digest,
              ref: stg.targetRef,
              token,
              nowMs: simNow,
            },
          );
          const coreGatesRes = evaluateStageGates(localState, stg.digest, stg.targetRef, simNow);
          if (!doGatesRpc.data.ok || !coreGatesRes.ok) {
            recordFail(
              step,
              action,
              `Gate eval failed: DO=${JSON.stringify(doGatesRpc.data)} core=${JSON.stringify(coreGatesRes)}`,
            );
            continue;
          }
          if (!gateEvaluationsEqual(doGatesRpc.data.value, coreGatesRes.value)) {
            recordFail(
              step,
              action,
              `DO getStageGates diverged from core evaluateStageGates!\nDO=${JSON.stringify(doGatesRpc.data.value)}\ncore=${JSON.stringify(coreGatesRes.value)}`,
            );
            continue;
          }
          gateInvariantChecks++;
          const evalRes = doGatesRpc.data.value;
          const expired = isStageExpiredAt(stg, simNow);

          if (evalRes.ready && !expired) {
            // Collect exact eligible approval_digests returned by evaluateStageGates
            const eligibleDigests = Array.from(
              new Set(evalRes.gates.flatMap((g) => g.approvals.map((a) => a.digest))),
            );
            const promUnsigned: PromoteManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "promote",
              bedstone_id: bedstoneId,
              ref: stg.targetRef,
              parents: [stg.baseCommit],
              policy_ref: activePolicyDigest,
              signed_at: simNow,
              stage_digest: stg.digest,
              approval_digests: eligibleDigests,
              tree_digest: stg.treeDigest,
              message: `gated promote step ${step}`,
            };

            // Negative check: unauthorized observer executor MUST be rejected even when ready === true
            if (isActive("observer1") && prng.bool(0.5)) {
              const badExecSig = await mustSignEd25519(observer1, "observer1", promUnsigned);
              await submitAdversarial(
                step,
                "unauthorized_gate_executor",
                { ...promUnsigned, signatures: [badExecSig] },
                undefined,
                ["InsufficientRole", "QuorumNotMet"],
              );
            }

            // Positive invariant: authorized approvalGateExecutorRoles executor MUST succeed!
            const execSig = await mustSignEd25519(executor1, "executor1", promUnsigned);
            const promDigest = await submitValid(
              step,
              "gate_ready_promote",
              { ...promUnsigned, signatures: [execSig] },
              undefined,
              true,
            );
            if (promDigest) {
              gatedPromotesAccepted++;
              refs[stg.targetRef] = promDigest;
              // Reconstruct refTrees[stg.targetRef] from stage tree
              const nextFiles: Record<string, string | Uint8Array> = {};
              for (const [p, entry] of Object.entries(stg.tree)) {
                const b = await localBlobStore.get(entry.sha256);
                if (b) nextFiles[p] = b;
              }
              refTrees[stg.targetRef] = nextFiles;
              stg.status = "promoted";
              for (const other of stages) {
                if (
                  other !== stg &&
                  other.status === "open" &&
                  other.baseCommit === stg.baseCommit &&
                  other.targetRef === stg.targetRef
                ) {
                  other.status = "superseded";
                }
              }
            }
          } else {
            // Negative invariant: an expired stage, or one with ready === false, MUST NOT promote!
            const promUnsigned: PromoteManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "promote",
              bedstone_id: bedstoneId,
              ref: stg.targetRef,
              parents: [stg.baseCommit],
              policy_ref: activePolicyDigest,
              signed_at: simNow,
              stage_digest: stg.digest,
              ...(stg.approvalDigests.length > 0
                ? { approval_digests: stg.approvalDigests.slice(0, 32) }
                : {}),
              tree_digest: stg.treeDigest,
              message: `not-ready promote attempt step ${step}`,
            };
            const execSig = await mustSignEd25519(executor1, "executor1", promUnsigned);
            await submitAdversarial(
              step,
              expired ? "expired_stage_promote" : "gate_not_ready_promote",
              { ...promUnsigned, signatures: [execSig] },
              undefined,
              expired
                ? ["BindingMismatch"]
                : ["QuorumNotMet", "DeviceBoundKeyRequired", "UserVerificationRequired"],
            );
          }
        } else if (action === "chained_ticket_delta") {
          const tid = prng.pick(["T-1", "T-2", "T-3"]);
          const existing = tickets.get(tid);
          const unsigned: TicketDeltaManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "ticket_delta",
            bedstone_id: bedstoneId,
            policy_ref: activePolicyDigest,
            parents: [existing ? existing.lastDeltaDigest : activePolicyDigest],
            signed_at: simNow,
            ticket_id: tid,
            ...(existing ? { prev_ticket_delta: existing.lastDeltaDigest } : { title: `Chained ${tid}` }),
            status: prng.pick<TicketStatus>(["open", "in_progress", "blocked", "resolved", "closed"]),
            comment: `linear chain step ${step}`,
          };
          const sig = await mustSignEd25519(executor1, "executor1", unsigned);
          const digest = await submitValid(step, action, { ...unsigned, signatures: [sig] }, undefined, true);
          if (digest) {
            if (existing) {
              existing.lastDeltaDigest = digest;
              existing.lastSignedAt = simNow;
              existing.history.push(digest);
              chainedTicketDeltas++;
            } else {
              tickets.set(tid, {
                ticketId: tid,
                lastDeltaDigest: digest,
                lastSignedAt: simNow,
                history: [digest],
              });
            }
          }
        } else if (action === "concurrent_ticket_cas") {
          const allTickets = Array.from(tickets.values());
          if (allTickets.length === 0) continue;
          const tA = prng.pick(allTickets);
          // Race 4 competing chained ticket_deltas on the same ticket head: MUST produce exactly 1 winner & 3 HeadMismatch!
          const items: Array<{ artifact: SignedArtifact; nowMs: number }> = [];
          for (let c = 0; c < 4; c++) {
            const u: TicketDeltaManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "ticket_delta",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [tA.lastDeltaDigest],
              signed_at: simNow,
              ticket_id: tA.ticketId,
              prev_ticket_delta: tA.lastDeltaDigest,
              comment: `cas-racer-${step}-${c}`,
            };
            const s = await mustSignEd25519(executor1, "executor1", u);
            items.push({ artifact: { ...u, signatures: [s] }, nowMs: simNow });
          }
          const casRpc = await postEvalJson<{
            ok: boolean;
            outcomes: Array<{ status: string; digest?: string; code?: string; message?: string; error?: string }>;
          }>(worker, "/eval/do-rpc", {
            repoKey,
            action: "concurrentSubmit",
            items,
            token,
            nowMs: simNow,
            enforceClockWindow: true,
            requireActivePolicyHead: true,
          });
          const winners = casRpc.data.outcomes.filter((o) => o.status === "ok");
          const headMismatches = casRpc.data.outcomes.filter(
            (o) => o.status === "err" && o.code === "HeadMismatch",
          );
          if (winners.length !== 1 || headMismatches.length !== 3) {
            recordFail(
              step,
              action,
              `Expected 1 winner + 3 HeadMismatch on concurrent prev_ticket_delta CAS, got ${JSON.stringify(casRpc.data.outcomes)}`,
            );
            continue;
          }
          const winDigest = winners[0]!.digest!;
          const winIdx = casRpc.data.outcomes.findIndex((o) => o.status === "ok");
          const winArtifact = items[winIdx]!.artifact;
          const localRes = await verifyArtifact(
            { artifact: winArtifact, state: localState },
            { ports: { blobs: localBlobStore, clock: { now: () => simNow } }, mode: "live", verifyBlobs: true },
          );
          if (!localRes.ok) {
            recordFail(step, action, `Winning CAS ticket_delta failed local verify: ${localRes.error.code}`);
            continue;
          }
          localState = localRes.value.state;
          tA.lastDeltaDigest = winDigest;
          tA.lastSignedAt = simNow;
          tA.history.push(winDigest);
          validAccepted++;
          chainedTicketDeltas++;
          adversarialRejected += 3;
          adversarialBreakdown["ticket_chain_concurrent_cas_loser"] =
            (adversarialBreakdown["ticket_chain_concurrent_cas_loser"] ?? 0) + 3;
          await checkAndAdvanceCheckpoint(step, "concurrent_ticket_cas_cp", true);
        } else if (action === "permanent_non_branch") {
          if (prng.bool(0.5)) {
            const unsigned: NoteManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "note",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              title: `Note ${step}`,
              body: `Permanent note body at step ${step}`,
              tags: ["v02"],
            };
            const sig = await mustSignEd25519(executor1, "executor1", unsigned);
            await submitValid(step, action, { ...unsigned, signatures: [sig] }, undefined, true);
          } else {
            const resolves = openAlerts.length > 0 && prng.bool(0.4) ? openAlerts.shift() : undefined;
            const unsigned: AlertManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "alert",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              severity: prng.pick<AlertSeverity>(["info", "low", "medium", "high", "critical"]),
              code: `ALT_${step}`,
              message: `Alert at step ${step}`,
              target_digests: [refs["main"]!],
              ...(resolves ? { resolves_alert: resolves } : {}),
            };
            const sig = await mustSignEd25519(observer1, "observer1", unsigned);
            const d = await submitValid(step, action, { ...unsigned, signatures: [sig] }, undefined, true);
            if (d && !resolves) openAlerts.push(d);
          }
        } else if (action === "emergency_revocation") {
          // Pick an expendable active signer whose revocation will NOT trigger anti-lockout
          const revocablePool: string[] = [];
          for (const cid of ["issuer2", "approver-ed-2", "approver-sync-2", "approver-hw-2", "host-cp-2", ...disposableSigners.keys()]) {
            if (isActive(cid)) revocablePool.push(cid);
          }
          if (revocablePool.length === 0) continue;
          const targetId = prng.pick(revocablePool);
          const nextPolicy: Policy = {
            ...currentPolicy,
            signers: {
              ...currentPolicy.signers,
              [targetId]: {
                ...currentPolicy.signers[targetId]!,
                revoked: true,
                revokedAt: simNow - prng.range(0, 200),
              },
            },
          };
          const unsigned: PolicyManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "policy",
            bedstone_id: bedstoneId,
            ref: "policy",
            parents: [activePolicyDigest],
            policy_ref: activePolicyDigest,
            signed_at: simNow,
            policy: nextPolicy,
            reason: `steward emergency revoke ${targetId} at step ${step}`,
          };
          const useS1 = prng.bool(0.5);
          const sig = await mustSignEd25519(useS1 ? steward1 : steward2, useS1 ? "steward1" : "steward2", unsigned);
          const digest = await submitValid(step, action, { ...unsigned, signatures: [sig] }, undefined, true);
          if (digest) {
            currentPolicy = nextPolicy;
            activePolicyDigest = digest;
            refs["policy"] = digest;
            emergencyRevocationsAccepted++;

            // If we just revoked issuer2 and have a previously issued cert from issuer2, replay it -> MUST get KeyRevoked!
            if (targetId === "issuer2") {
              const oldCert = issuedCerts.find((c) => c.issuerId === "issuer2");
              if (oldCert && simNow <= oldCert.cert.not_after) {
                const replayUnsigned: NoteManifestUnsigned = {
                  format: FORMAT_VERSION,
                  kind: "note",
                  bedstone_id: bedstoneId,
                  policy_ref: activePolicyDigest,
                  parents: [activePolicyDigest],
                  signed_at: simNow,
                  body: "replay after emergency revocation",
                };
                const rSig = await signArtifactWithDelegation(oldCert.delegatePair.privateKey, oldCert.cert, replayUnsigned);
                if (rSig.ok) {
                  await submitAdversarial(
                    step,
                    "revoked_issuer_midstream_replay",
                    { ...replayUnsigned, signatures: [rSig.value] },
                    undefined,
                    ["KeyRevoked"],
                  );
                }
              }
            }
          }
        } else if (action === "policy_quorum_update") {
          // Full 2-of-2 promoter policy update: either rotate approver-ed-1 key OR add a disposable signer / restore issuer2
          const nextSigners: Record<string, SignerEntry> = { ...currentPolicy.signers };
          let reason: string;
          if (prng.bool(0.45)) {
            approverEd1 = await generateEd25519KeyPair();
            nextSigners["approver-ed-1"] = {
              ...nextSigners["approver-ed-1"]!,
              public_key: approverEd1.publicKeyBase64Url,
              revoked: false,
              revokedAt: undefined,
            };
            reason = `rotate approver-ed-1 key at step ${step}`;
          } else {
            const dispId = `disp-${step}`;
            const dispPair = await generateEd25519KeyPair();
            disposableSigners.set(dispId, dispPair);
            nextSigners[dispId] = {
              id: dispId,
              algorithm: "ed25519",
              public_key: dispPair.publicKeyBase64Url,
              roles: ["stage", "contributor"],
            };
            if (!isActive("issuer2") && prng.bool(0.5)) {
              nextSigners["issuer2"] = {
                ...nextSigners["issuer2"]!,
                revoked: false,
                revokedAt: undefined,
              };
            }
            reason = `policyQuorum add ${dispId} at step ${step}`;
          }
          const nextPolicy: Policy = { ...currentPolicy, signers: nextSigners };
          const unsigned: PolicyManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "policy",
            bedstone_id: bedstoneId,
            ref: "policy",
            parents: [activePolicyDigest],
            policy_ref: activePolicyDigest,
            signed_at: simNow,
            policy: nextPolicy,
            reason,
          };
          const sig1 = await signArtifactWebAuthn(promoter1.privateKey, unsigned, {
            rpId: RP_ID,
            signerId: "promoter1",
            origin: ORIGIN,
            be: false,
          });
          const sig2 = await signArtifactWebAuthn(promoter2.privateKey, unsigned, {
            rpId: RP_ID,
            signerId: "promoter2",
            origin: ORIGIN,
            be: false,
          });
          const digest = await submitValid(step, action, { ...unsigned, signatures: [sig1, sig2] }, undefined, true);
          if (digest) {
            currentPolicy = nextPolicy;
            activePolicyDigest = digest;
            refs["policy"] = digest;
          }
        } else if (action === "gc_and_verify") {
          advanceClock(prng.range(10_000, 25_000));
          const preCp = checkpointHistory[checkpointHistory.length - 1]!;
          const prePermRes = await computePermanentNonBranchDigest(localState);
          if (!prePermRes.ok) {
            recordFail(step, action, `computePermanentNonBranchDigest failed: ${prePermRes.error.message}`);
            continue;
          }

          const gcRpc = await postEvalJson<Result<{ deletedStages: string[] }, BedstoneError>>(
            worker,
            "/eval/do-rpc",
            {
              repoKey,
              action: "gcStages",
              token,
              nowMs: simNow,
            },
          );
          if (!gcRpc.data.ok) {
            recordFail(step, action, `gcStages failed: ${gcRpc.data.error.code} ${gcRpc.data.error.message}`);
            continue;
          }
          gcCycles++;
          const deletedSet = new Set(gcRpc.data.value.deletedStages);
          stagesDeletedByGc += deletedSet.size;

          for (const stg of stages) {
            const isAuthorRevoked = stg.status === "open" && isOrphanedByRevocation(stg);
            if (isAuthorRevoked && !deletedSet.has(stg.digest)) {
              recordFail(step, action, `GC kept open no-TTL stage ${stg.digest} of a revoked signer!`);
            }
            if (deletedSet.has(stg.digest)) {
              if (stg.status === "promoted") {
                recordFail(step, action, `GC deleted promoted stage ${stg.digest}!`);
              }
              // Check latest-decision-wins: if stage was NOT expired, NOT superseded and NOT orphaned by revocation, and NO signer's latest decision is "rejected", it MUST NOT be GC'd!
              const isExpired = stg.ttlMs !== undefined && stg.signedAt + stg.ttlMs <= simNow;
              const hasLatestRejection = Array.from(stg.latestDecisionBySigner.values()).some(
                (d) => d.decision === "rejected",
              );
              if (stg.status === "open" && !isExpired && !isAuthorRevoked && !hasLatestRejection) {
                recordFail(
                  step,
                  action,
                  `GC prematurely deleted non-expired, non-rejected (or re-approved) open stage ${stg.digest}!`,
                );
              }
              stg.status = "gc";
            }
          }

          // Full rebuild + Node & Bun offline verification + checkpoint GC invariance check
          await runFullParityCheckpoint(step, "post_gc_parity");
          const postPermRes = await computePermanentNonBranchDigest(localState);
          if (
            !postPermRes.ok ||
            postPermRes.value.digest !== prePermRes.value.digest ||
            postPermRes.value.count !== prePermRes.value.count
          ) {
            recordFail(
              step,
              action,
              `GC altered permanent_non_branch digest/count! before=${JSON.stringify(prePermRes)} after=${JSON.stringify(postPermRes)}`,
            );
          }
          await checkAndAdvanceCheckpoint(step, "post_gc_checkpoint", false);
          const postCp = checkpointHistory[checkpointHistory.length - 1]!;
          if (postCp.version < preCp.version) {
            recordFail(step, action, `Checkpoint version decremented across GC: ${preCp.version} -> ${postCp.version}`);
          }
        } else {
          // ── Adversarial v0.2 attack battery across all 4 phases ──
          const attackKind = prng.int(20);
          if (attackKind === 0) {
            // Delegated forbidden kind (commit / promote / policy / approval)
            const certRec = await issueCertForActiveIssuer(["stage", "note"]);
            if (!certRec) continue;
            const badApproval: Record<string, unknown> = {
              format: FORMAT_VERSION,
              kind: "approval",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              target_digest: refs["main"]!,
              decision: "approved",
              scope: "code-review",
            };
            const sig = await signRawWithDelegation(
              certRec.delegatePair.privateKey,
              certRec.cert as unknown as Record<string, unknown>,
              certRec.delegateId,
              badApproval,
            );
            await submitAdversarial(step, "delegated_forbidden_kind", { ...badApproval, signatures: [sig] }, undefined, [
              "InsufficientRole",
            ]);
          } else if (attackKind === 1) {
            // Delegated sibling path-prefix escape or deletion outside prefix
            const certRec = await issueCertForActiveIssuer(["stage"], "main");
            if (!certRec) continue;
            const baseCommit = refs["main"]!;
            const filesCopy: Record<string, string | Uint8Array> = { ...refTrees["main"]! };
            if (prng.bool(0.5)) {
              filesCopy["work2/escape.txt"] = "sibling prefix escape\n";
            } else {
              delete filesCopy["secret/protected.txt"];
            }
            const treeRes = await makeTreeWithBlobs(filesCopy);
            const unsigned: StageManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "stage",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              stage_id: `stg-esc-${step}`,
              base_commit: baseCommit,
              parents: [baseCommit],
              signed_at: simNow,
              tree: treeRes.tree,
              tree_digest: treeRes.treeDigest,
              summary: "path escape",
              target_ref: "main",
            };
            const sig = await signArtifactWithDelegation(certRec.delegatePair.privateKey, certRec.cert, unsigned);
            if (sig.ok) {
              await submitAdversarial(step, "delegated_path_escape", { ...unsigned, signatures: [sig.value] }, treeRes.blobs, [
                "InsufficientRole",
              ]);
            }
          } else if (attackKind === 2) {
            // Delegated TTL exceedance
            const delPair = await generateEd25519KeyPair();
            const badCert = await signRawDelegation(
              issuer1.privateKey,
              {
                format: FORMAT_VERSION,
                type: "delegation_cert",
                bedstone_id: bedstoneId,
                issuer_id: "issuer1",
                policy_ref: activePolicyDigest,
                delegate_id: "del-ttl",
                delegate_algorithm: "ed25519",
                delegate_public_key: delPair.publicKeyBase64Url,
                allowed_kinds: ["note"],
                allowed_path_prefixes: ["work/"],
                allowed_target_refs: ["main"],
                issued_at: simNow,
                not_before: simNow,
                not_after: simNow + 300_001,
              },
              "issuer1",
            );
            const noteU: NoteManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "note",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              body: "ttl exceeded",
            };
            const sig = await signRawWithDelegation(
              delPair.privateKey,
              badCert,
              "del-ttl",
              noteU as unknown as Record<string, unknown>,
            );
            await submitAdversarial(step, "delegated_ttl_exceeded", { ...noteU, signatures: [sig] }, undefined, [
              "InsufficientRole",
            ]);
          } else if (attackKind === 3) {
            // Delegated claims tampering or cross-repo replay
            const certRec = await issueCertForActiveIssuer(["note"]);
            if (!certRec) continue;
            const tampered = cloneJson(certRec.cert) as unknown as Record<string, unknown>;
            if (prng.bool(0.5)) {
              (tampered["claims"] as Record<string, string>)["actor"] = "hijacked";
            } else {
              tampered["bedstone_id"] = formatBedstoneId(prng.hex(64));
            }
            const noteU: NoteManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "note",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              body: "tampered cert",
            };
            const sig = await signRawWithDelegation(
              certRec.delegatePair.privateKey,
              tampered,
              certRec.delegateId,
              noteU as unknown as Record<string, unknown>,
            );
            await submitAdversarial(step, "delegated_claims_or_repo_tamper", { ...noteU, signatures: [sig] }, undefined, [
              "BindingMismatch",
            ]);
          } else if (attackKind === 4) {
            // Small-order Ed25519 delegate_public_key
            const lowHex = prng.pick(ED25519_LOW_ORDER_HEX);
            const lowBytes = (hexToBytes(lowHex) as { ok: true; value: Uint8Array }).value;
            const dummyKey = await generateEd25519KeyPair();
            const badCert = await signRawDelegation(
              issuer1.privateKey,
              {
                format: FORMAT_VERSION,
                type: "delegation_cert",
                bedstone_id: bedstoneId,
                issuer_id: "issuer1",
                policy_ref: activePolicyDigest,
                delegate_id: "del-low",
                delegate_algorithm: "ed25519",
                delegate_public_key: bytesToBase64Url(lowBytes),
                allowed_kinds: ["note"],
                allowed_path_prefixes: ["work/"],
                allowed_target_refs: ["main"],
                issued_at: simNow,
                not_before: simNow,
                not_after: simNow + 60_000,
              },
              "issuer1",
            );
            const noteU: NoteManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "note",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              body: "low order key",
            };
            const sig = await signRawWithDelegation(
              dummyKey.privateKey,
              badCert,
              "del-low",
              noteU as unknown as Record<string, unknown>,
            );
            await submitAdversarial(step, "delegated_small_order_key", { ...noteU, signatures: [sig] }, undefined, [
              "InvalidManifest",
            ]);
          } else if (attackKind === 5) {
            // Delegated target-ref escape
            const certRec = await issueCertForActiveIssuer(["stage"], "main");
            if (!certRec) continue;
            const baseCommit = refs["main"]!;
            const filesCopy = { ...refTrees["main"]!, [`${certRec.cert.allowed_path_prefixes![0]!}refesc-${step}.txt`]: "x" };
            const treeRes = await makeTreeWithBlobs(filesCopy);
            const unsigned: StageManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "stage",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              stage_id: `stg-refesc-${step}`,
              base_commit: baseCommit,
              parents: [baseCommit],
              signed_at: simNow,
              tree: treeRes.tree,
              tree_digest: treeRes.treeDigest,
              summary: "ref escape",
              target_ref: "staging",
            };
            const sig = await signArtifactWithDelegation(certRec.delegatePair.privateKey, certRec.cert, unsigned);
            if (sig.ok) {
              await submitAdversarial(step, "delegated_target_ref_escape", { ...unsigned, signatures: [sig.value] }, treeRes.blobs, [
                "InsufficientRole",
              ]);
            }
          } else if (attackKind === 6) {
            // Emergency revocation sneak-in: signer addition or role tweak
            const sneakyPair = await generateEd25519KeyPair();
            const mutPol: Policy = prng.bool(0.5)
              ? {
                  ...currentPolicy,
                  signers: {
                    ...currentPolicy.signers,
                    observer1: { ...currentPolicy.signers["observer1"]!, revoked: true },
                    [`sneak-${step}`]: {
                      id: `sneak-${step}`,
                      algorithm: "ed25519",
                      public_key: sneakyPair.publicKeyBase64Url,
                      roles: ["promoter"],
                    },
                  },
                }
              : {
                  ...currentPolicy,
                  signers: {
                    ...currentPolicy.signers,
                    observer1: { ...currentPolicy.signers["observer1"]!, revoked: true },
                    executor1: { ...currentPolicy.signers["executor1"]!, roles: ["contributor", "promoter"] },
                  },
                };
            const unsigned: PolicyManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "policy",
              bedstone_id: bedstoneId,
              ref: "policy",
              parents: [activePolicyDigest],
              policy_ref: activePolicyDigest,
              signed_at: simNow,
              policy: mutPol,
            };
            const sig = await mustSignEd25519(steward1, "steward1", unsigned);
            await submitAdversarial(step, "revocation_sneak_add_or_role", { ...unsigned, signatures: [sig] }, undefined, [
              "InsufficientRole",
            ]);
          } else if (attackKind === 7) {
            // Emergency revocation: revoke promoter OR delayed/future revokedAt
            const mutPol: Policy = prng.bool(0.5)
              ? {
                  ...currentPolicy,
                  signers: {
                    ...currentPolicy.signers,
                    promoter2: { ...currentPolicy.signers["promoter2"]!, revoked: true },
                  },
                }
              : {
                  ...currentPolicy,
                  signers: {
                    ...currentPolicy.signers,
                    observer1: {
                      ...currentPolicy.signers["observer1"]!,
                      revoked: true,
                      revokedAt: simNow + 60_000,
                    },
                  },
                };
            const unsigned: PolicyManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "policy",
              bedstone_id: bedstoneId,
              ref: "policy",
              parents: [activePolicyDigest],
              policy_ref: activePolicyDigest,
              signed_at: simNow,
              policy: mutPol,
            };
            const sig = await mustSignEd25519(steward1, "steward1", unsigned);
            await submitAdversarial(step, "revocation_promoter_or_future_ts", { ...unsigned, signatures: [sig] }, undefined, [
              "InsufficientRole",
            ]);
          } else if (attackKind === 8) {
            // Emergency revocation: checkpoint-signer lockout (revoking all checkpointPolicy signers)
            const nextSigners = { ...currentPolicy.signers };
            for (const cid of currentPolicy.checkpointPolicy!.signerIds) {
              nextSigners[cid] = { ...nextSigners[cid]!, revoked: true };
            }
            const unsigned: PolicyManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "policy",
              bedstone_id: bedstoneId,
              ref: "policy",
              parents: [activePolicyDigest],
              policy_ref: activePolicyDigest,
              signed_at: simNow,
              policy: { ...currentPolicy, signers: nextSigners },
            };
            const sig = await mustSignEd25519(steward1, "steward1", unsigned);
            await submitAdversarial(step, "revocation_checkpoint_lockout", { ...unsigned, signatures: [sig] }, undefined, [
              "InvalidManifest",
              "InsufficientRole",
            ]);
          } else if (attackKind === 9) {
            // Emergency revocation: unrevoke an already-revoked signer
            const revokedId = Object.keys(currentPolicy.signers).find((id) => currentPolicy.signers[id]!.revoked === true);
            if (!revokedId) continue;
            const unsigned: PolicyManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "policy",
              bedstone_id: bedstoneId,
              ref: "policy",
              parents: [activePolicyDigest],
              policy_ref: activePolicyDigest,
              signed_at: simNow,
              policy: {
                ...currentPolicy,
                signers: {
                  ...currentPolicy.signers,
                  [revokedId]: { ...currentPolicy.signers[revokedId]!, revoked: false, revokedAt: undefined },
                  observer1: { ...currentPolicy.signers["observer1"]!, revoked: true },
                },
              },
            };
            const sig = await mustSignEd25519(steward1, "steward1", unsigned);
            await submitAdversarial(step, "revocation_unrevoke", { ...unsigned, signatures: [sig] }, undefined, [
              "InsufficientRole",
            ]);
          } else if (attackKind === 10) {
            // Ticket chain: wrong ticket OR wrong kind
            const allTickets = Array.from(tickets.values());
            if (allTickets.length < 2) continue;
            const tA = allTickets[0]!;
            const tB = allTickets[1]!;
            const badPrev = prng.bool(0.5) ? tB.lastDeltaDigest : activePolicyDigest;
            const unsigned: TicketDeltaManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "ticket_delta",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [tA.lastDeltaDigest],
              signed_at: simNow,
              ticket_id: tA.ticketId,
              prev_ticket_delta: badPrev,
              comment: "bad prev_ticket_delta",
            };
            const sig = await mustSignEd25519(executor1, "executor1", unsigned);
            await submitAdversarial(step, "ticket_chain_wrong_ticket_or_kind", { ...unsigned, signatures: [sig] }, undefined, [
              "BindingMismatch",
            ]);
          } else if (attackKind === 11) {
            // Ticket chain: timestamp regression
            const allTickets = Array.from(tickets.values());
            if (allTickets.length === 0) continue;
            const tA = prng.pick(allTickets);
            const unsigned: TicketDeltaManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "ticket_delta",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [tA.lastDeltaDigest],
              signed_at: tA.lastSignedAt - 1,
              ticket_id: tA.ticketId,
              prev_ticket_delta: tA.lastDeltaDigest,
              comment: "ts regression",
            };
            const sig = await mustSignEd25519(executor1, "executor1", unsigned);
            await submitAdversarial(step, "ticket_chain_ts_regression", { ...unsigned, signatures: [sig] }, undefined, [
              "BindingMismatch",
            ]);
          } else if (attackKind === 12) {
            // Ticket chain: live fork (chaining from older delta of same ticket)
            const forked = Array.from(tickets.values()).find((t) => t.history.length >= 2);
            if (!forked) continue;
            const stalePrev = forked.history[forked.history.length - 2]!;
            const unsigned: TicketDeltaManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "ticket_delta",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [forked.lastDeltaDigest],
              signed_at: simNow,
              ticket_id: forked.ticketId,
              prev_ticket_delta: stalePrev,
              comment: "live fork attempt",
            };
            const sig = await mustSignEd25519(executor1, "executor1", unsigned);
            await submitAdversarial(step, "ticket_chain_live_fork", { ...unsigned, signatures: [sig] }, undefined, [
              "HeadMismatch",
            ]);
          } else if (attackKind === 13) {
            // Checkpoint rollback v(N-1) against pin vN
            if (checkpointHistory.length < 2) continue;
            adversarialBreakdown["checkpoint_rollback"] = (adversarialBreakdown["checkpoint_rollback"] ?? 0) + 1;
            const older = checkpointHistory[checkpointHistory.length - 2]!;
            const latest = checkpointHistory[checkpointHistory.length - 1]!;
            const r = await verifyCheckpoint(
              {
                checkpoint: older.checkpoint,
                state: localState,
                pinnedCheckpoint: latest.pin,
              },
              { mode: "offline" },
            );
            if (r.ok) {
              recordFail(step, "adv:checkpoint_rollback", "Rollback checkpoint unexpectedly verified!");
            } else {
              adversarialRejected++;
            }
          } else if (attackKind === 14) {
            // Checkpoint equivocation at vN OR broken prev_checkpoint_digest at v(N+1)
            const latest = checkpointHistory[checkpointHistory.length - 1]!;
            const isEquiv = prng.bool(0.5);
            const label = isEquiv ? "checkpoint_equivocation" : "checkpoint_broken_prev_digest";
            adversarialBreakdown[label] = (adversarialBreakdown[label] ?? 0) + 1;
            const badUnsignedRes = await buildUnsignedCheckpoint(localState, {
              checkpointVersion: isEquiv ? latest.version : latest.version + 1,
              ...(isEquiv
                ? latest.checkpoint.prev_checkpoint_digest
                  ? { prevCheckpointDigest: latest.checkpoint.prev_checkpoint_digest }
                  : {}
                : { prevCheckpointDigest: prng.hex(64) }),
              signedAt: latest.checkpoint.signed_at + 1,
            });
            if (badUnsignedRes.ok) {
              const badSigned = await signCheckpoint(badUnsignedRes.value, "host-cp-1", hostCp1.privateKey);
              if (badSigned.ok) {
                const r = await verifyCheckpoint(
                  {
                    checkpoint: badSigned.value,
                    state: localState,
                    pinnedCheckpoint: latest.pin,
                  },
                  { mode: "offline" },
                );
                if (r.ok || r.error.code !== "BindingMismatch") {
                  recordFail(step, `adv:${label}`, `Expected BindingMismatch, got ${JSON.stringify(r)}`);
                } else {
                  adversarialRejected++;
                }
              }
            }
          } else if (attackKind === 15) {
            // Checkpoint omission attack: remove one permanent non-branch artifact from localState and assert verifyCheckpoint rejects!
            const latest = checkpointHistory[checkpointHistory.length - 1]!;
            const permIdx = localState.artifacts.findIndex(
              (a) =>
                a.artifact.kind === "ticket_delta" ||
                a.artifact.kind === "note" ||
                a.artifact.kind === "alert" ||
                a.artifact.kind === "approval",
            );
            if (permIdx < 0) continue;
            adversarialBreakdown["checkpoint_omit_perm_artifact"] =
              (adversarialBreakdown["checkpoint_omit_perm_artifact"] ?? 0) + 1;
            const strippedState: VerifiedRepoState = {
              ...localState,
              artifacts: localState.artifacts.filter((_, i) => i !== permIdx),
            };
            const r = await verifyCheckpoint(
              { checkpoint: latest.checkpoint, state: strippedState },
              { mode: "offline" },
            );
            if (r.ok || r.error.code !== "DigestMismatch") {
              recordFail(step, "adv:checkpoint_omit_perm_artifact", `Expected DigestMismatch, got ${JSON.stringify(r)}`);
            } else {
              adversarialRejected++;
            }
          } else if (attackKind === 16) {
            // Nested delegation attack
            const certRec = await issueCertForActiveIssuer(["note"]);
            if (!certRec) continue;
            const del2 = await generateEd25519KeyPair();
            const innerU: Record<string, unknown> = {
              format: FORMAT_VERSION,
              type: "delegation_cert",
              bedstone_id: bedstoneId,
              issuer_id: certRec.delegateId,
              policy_ref: activePolicyDigest,
              delegate_id: "nested-del",
              delegate_algorithm: "ed25519",
              delegate_public_key: del2.publicKeyBase64Url,
              allowed_kinds: ["note"],
              issued_at: simNow,
              not_before: simNow,
              not_after: simNow + 30_000,
            };
            const innerD = await computeDelegationCertDigest(innerU);
            if (!innerD.ok) continue;
            const innerSig = await signEd25519(certRec.delegatePair.privateKey, innerD.value);
            if (!innerSig.ok) continue;
            const nestedCert: Record<string, unknown> = {
              ...innerU,
              issuer_signature: {
                algorithm: "delegated-ed25519",
                signer_id: certRec.delegateId,
                delegation: certRec.cert,
                signature: innerSig.value,
              },
            };
            const noteU: NoteManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "note",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              body: "nested delegation",
            };
            const outerSig = await signRawWithDelegation(
              del2.privateKey,
              nestedCert,
              "nested-del",
              noteU as unknown as Record<string, unknown>,
            );
            await submitAdversarial(step, "delegated_nested_cert", { ...noteU, signatures: [outerSig] }, undefined, [
              "InvalidManifest",
            ]);
          } else if (attackKind === 17) {
            // Emergency revocation: gate lockout (revoking all eligible approvers for code-review)
            const nextSigners = { ...currentPolicy.signers };
            for (const [sid, s] of Object.entries(nextSigners)) {
              if (s.approvalScopes?.includes("code-review")) {
                nextSigners[sid] = { ...s, revoked: true };
              }
            }
            const unsigned: PolicyManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "policy",
              bedstone_id: bedstoneId,
              ref: "policy",
              parents: [activePolicyDigest],
              policy_ref: activePolicyDigest,
              signed_at: simNow,
              policy: { ...currentPolicy, signers: nextSigners },
            };
            const sig = await mustSignEd25519(steward1, "steward1", unsigned);
            await submitAdversarial(step, "revocation_gate_lockout", { ...unsigned, signatures: [sig] }, undefined, [
              "InvalidManifest",
              "InsufficientRole",
            ]);
          } else if (attackKind === 18) {
            // Checkpoint tamper refs or permanent_non_branch_count
            const latest = checkpointHistory[checkpointHistory.length - 1]!;
            const isRefs = prng.bool(0.5);
            const label = isRefs ? "checkpoint_tampered_refs" : "checkpoint_tampered_count";
            adversarialBreakdown[label] = (adversarialBreakdown[label] ?? 0) + 1;
            const uRes = await buildUnsignedCheckpoint(localState, {
              checkpointVersion: latest.version + 1,
              prevCheckpointDigest: latest.digest,
              signedAt: simNow,
            });
            if (uRes.ok) {
              const tamperedU: CheckpointUnsigned = isRefs
                ? { ...uRes.value, refs: { ...uRes.value.refs, main: prng.hex(64) } }
                : { ...uRes.value, permanent_non_branch_count: uRes.value.permanent_non_branch_count + 1 };
              const signedBad = await signCheckpoint(tamperedU, "host-cp-1", hostCp1.privateKey);
              if (signedBad.ok) {
                const r = await verifyCheckpoint(
                  {
                    checkpoint: signedBad.value,
                    state: localState,
                    pinnedCheckpoint: latest.pin,
                  },
                  { mode: "offline" },
                );
                if (r.ok) {
                  recordFail(step, `adv:${label}`, "Tampered checkpoint unexpectedly verified!");
                } else {
                  adversarialRejected++;
                }
              }
            }
          } else {
            // Issuer self-approval / self-promotion under distinctFromAuthor on a delegated stage
            const delStg = stages.find((s) => s.status === "open" && s.issuerId === "issuer1");
            if (!delStg || !isActive("issuer1")) continue;
            const evBefore = evaluateStageGates(localState, delStg.digest, delStg.targetRef, simNow);
            if (!evBefore.ok) continue;
            const crBefore = evBefore.value.gates.find((g) => g.scope === "code-review");
            // Submit approval by issuer1 (valid approval artifact, but MUST NOT satisfy code-review gate under distinctFromAuthor!)
            const appU: ApprovalManifestUnsigned = {
              format: FORMAT_VERSION,
              kind: "approval",
              bedstone_id: bedstoneId,
              policy_ref: activePolicyDigest,
              parents: [activePolicyDigest],
              signed_at: simNow,
              target_digest: delStg.digest,
              decision: "approved",
              scope: "code-review",
              comment: "issuer self-approval probe",
            };
            const appSig = await mustSignEd25519(issuer1, "issuer1", appU);
            const appDigest = await submitValid(step, "issuer_self_approval_probe", { ...appU, signatures: [appSig] }, undefined, true);
            if (appDigest) {
              const evAfter = evaluateStageGates(localState, delStg.digest, delStg.targetRef, simNow);
              if (!evAfter.ok) {
                recordFail(step, "adv:issuer_self_approval", `evaluateStageGates failed: ${evAfter.error.code}`);
                continue;
              }
              const crAfter = evAfter.value.gates.find((g) => g.scope === "code-review");
              if (
                crAfter &&
                crAfter.approvals.some((a) => a.signerId === "issuer1")
              ) {
                recordFail(
                  step,
                  "adv:issuer_self_approval",
                  `Delegated stage issuer "issuer1" was illegally counted as eligible approver under distinctFromAuthor=true!`,
                );
              } else if (crBefore && crAfter && crAfter.achieved > crBefore.achieved) {
                recordFail(
                  step,
                  "adv:issuer_self_approval",
                  `Issuer self-approval increased achieved count from ${crBefore.achieved} to ${crAfter.achieved}!`,
                );
              } else {
                adversarialBreakdown["issuer_self_approval_excluded"] =
                  (adversarialBreakdown["issuer_self_approval_excluded"] ?? 0) + 1;
                adversarialRejected++;
              }
            }
          }
        }

        if (step % checkpointEvery === 0 || step === steps) {
          await runFullParityCheckpoint(step, `periodic_parity_step_${step}`);
        }
      }

      totalValidAccepted += validAccepted;
      totalDelegatedAccepted += delegatedAccepted;
      totalEmergencyRevocations += emergencyRevocationsAccepted;
      totalGatedPromotes += gatedPromotesAccepted;
      totalGateInvariantChecks += gateInvariantChecks;
      totalChainedTicketDeltas += chainedTicketDeltas;
      totalAdversarialRejected += adversarialRejected;
      totalOfflineParityChecks += offlineParityChecks;

      runSummaries.push({
        runIndex,
        runSeed,
        stepsExecuted: steps,
        validAccepted,
        delegatedAccepted,
        emergencyRevocationsAccepted,
        gatedPromotesAccepted,
        gateInvariantChecks,
        chainedTicketDeltas,
        adversarialRejected,
        gcCycles,
        stagesDeletedByGc,
        finalCheckpointVersion: checkpointHistory[checkpointHistory.length - 1]?.version ?? 0,
        offlineParityChecks,
        finalArtifactCount: lastArtifactCount,
        finalStateSha: lastStateSha,
        elapsedMs: round2(performance.now() - runStart),
      });
    }
  } finally {
    if (ownWorker) {
      await worker.dispose();
    }
  }

  return {
    seed,
    runs,
    stepsPerRun: steps,
    totalSteps,
    totalValidAccepted,
    totalDelegatedAccepted,
    totalEmergencyRevocations,
    totalGatedPromotes,
    totalGateInvariantChecks,
    totalChainedTicketDeltas,
    totalAdversarialRejected,
    totalOfflineParityChecks,
    actionCounts,
    adversarialBreakdown,
    runSummaries,
    failures,
    elapsedMs: round2(performance.now() - t0),
    passed: failures.length === 0,
  };
}

export function formatV02StatefulReport(report: V02StatefulFuzzReport): string {
  const rows = report.runSummaries.map((r) => [
    String(r.runIndex + 1),
    String(r.runSeed),
    String(r.stepsExecuted),
    String(r.validAccepted),
    String(r.delegatedAccepted),
    String(r.emergencyRevocationsAccepted),
    `${r.gatedPromotesAccepted}/${r.gateInvariantChecks}`,
    String(r.chainedTicketDeltas),
    String(r.adversarialRejected),
    `${r.gcCycles} (${r.stagesDeletedByGc} del)`,
    `v${r.finalCheckpointVersion}`,
    String(r.offlineParityChecks),
    r.finalStateSha.slice(0, 12),
    `${r.elapsedMs} ms`,
  ]);
  const lines = [
    "### v0.2 Phases 1-4 Stateful Fuzzer (Delegation, Emergency Revocation, Scoped Approval Gates, TUF Checkpoints & Ticket Chaining)",
    `Seed: ${report.seed} | Runs: ${report.runs} | Steps/Run: ${report.stepsPerRun} | Gate Invariants: ${report.totalGateInvariantChecks} | Offline 3-Runtime Parity: ${report.totalOfflineParityChecks} | Failures: ${report.failures.length} | Time: ${report.elapsedMs} ms | Status: ${report.passed ? "PASS (zero drift)" : "FAIL"}`,
    "",
    formatMarkdownTable(
      [
        "Run",
        "Seed",
        "Steps",
        "Valid",
        "Deleg",
        "EmRev",
        "GateProm/Chk",
        "TktChain",
        "AdvRej",
        "GC (Del)",
        "CP Ver",
        "Parity",
        "State SHA",
        "Time",
      ],
      rows,
    ),
  ];
  if (report.failures.length > 0) {
    lines.push("", "Failures:");
    for (const f of report.failures.slice(0, 15)) {
      lines.push(`- run=${f.runIndex + 1} seed=${f.runSeed} step=${f.step} [${f.action}]: ${f.detail}`);
    }
  }
  return lines.join("\n");
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const seed = parseCliFlagInt(process.argv, "seed", 2026);
  const runs = parseCliFlagInt(process.argv, "runs", 3);
  const steps = parseCliFlagInt(process.argv, "steps", 50);
  const asJson = hasCliFlag(process.argv, "json");
  const report = await runV02StatefulFuzz({ seed, runs, steps });
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatV02StatefulReport(report));
  }
  if (!report.passed) {
    process.exit(1);
  }
}
