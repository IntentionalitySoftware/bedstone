import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  base64UrlToBytes,
  BEDSTONE_ERROR_CODES,
  buildUnsignedCheckpoint,
  bytesToBase64Url,
  canonicalizeJcs,
  computeCheckpointDigest,
  computeTreeDigest,
  createMemoryBlobStore,
  decodeBundle,
  derToP1363Signature,
  digestManifest,
  encodeBundle,
  FORMAT_VERSION,
  formatBedstoneId,
  hexToBytes,
  parseStrictCanonicalJson,
  sha256Hex,
  signArtifactWithDelegation,
  signCheckpoint,
  signDelegationCertificate,
  utf8Encode,
  validateSignedArtifact,
  verifyArtifact,
  verifyCheckpoint,
  verifyRepository,
  verifyWebAuthnAssertion,
  type CheckpointUnsigned,
  type DelegationCertificateUnsigned,
  type PinnedCheckpoint,
  type SignedCheckpoint,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type BedstoneError,
  type CommitManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type Result,
  type SignedArtifact,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
  type VerifiedRepoState,
} from "../../packages/core/dist/index.js";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeTreeWithBlobs,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "../shared/crypto-fixtures.js";
import { hasCliFlag, parseCliFlagInt, SeededPrng } from "../shared/prng.js";
import { formatMarkdownTable, round2 } from "../shared/stats.js";
import { ED25519_LOW_ORDER_HEX } from "./v02-differential-cases.js";

const VALID_ERROR_CODES = new Set<string>(BEDSTONE_ERROR_CODES);

export type MutationSurface =
  | "manifest"
  | "jcs"
  | "der"
  | "webauthn"
  | "bundle"
  | "blob"
  | "delegation"
  | "checkpoint";

export interface MutationFailure {
  readonly index: number;
  readonly surface: MutationSurface;
  readonly strategy: string;
  readonly detail: string;
}

export interface MutationFuzzReport {
  readonly seed: number;
  readonly totalMutations: number;
  readonly bySurface: Record<
    MutationSurface,
    {
      tested: number;
      failClosed: number;
      acceptedTamper: number;
      uncaughtExceptions: number;
      errorCodes: Record<string, number>;
    }
  >;
  readonly failures: readonly MutationFailure[];
  readonly elapsedMs: number;
  readonly passed: boolean;
}

function cloneJson<T>(val: T): T {
  return JSON.parse(JSON.stringify(val)) as T;
}

function flipBit(bytes: Uint8Array, prng: SeededPrng): Uint8Array {
  if (bytes.length === 0) return new Uint8Array([0xff]);
  const copy = new Uint8Array(bytes);
  const idx = prng.int(copy.length);
  copy[idx] = copy[idx]! ^ (1 << prng.int(8));
  return copy;
}

function truncateBytes(bytes: Uint8Array, prng: SeededPrng): Uint8Array {
  if (bytes.length <= 1) return new Uint8Array(0);
  return bytes.slice(0, prng.range(0, bytes.length - 1));
}

function extendBytes(bytes: Uint8Array, prng: SeededPrng): Uint8Array {
  const extra = prng.bytes(prng.range(1, 8));
  const out = new Uint8Array(bytes.length + extra.length);
  out.set(bytes, 0);
  out.set(extra, bytes.length);
  return out;
}

function mutateHexString(hex: string, prng: SeededPrng): string {
  const mode = prng.int(4);
  if (mode === 0) {
    // Flip one hex char to a different valid hex char
    const idx = prng.int(hex.length);
    const ch = hex[idx]!;
    const repl = ch === "a" ? "b" : "a";
    return hex.slice(0, idx) + repl + hex.slice(idx + 1);
  }
  if (mode === 1) return hex.slice(0, -1);
  if (mode === 2) return hex.toUpperCase();
  return "z".repeat(hex.length);
}

export async function runMutationFuzz(opts?: {
  readonly seed?: number;
  readonly totalMutations?: number;
}): Promise<MutationFuzzReport> {
  const t0 = performance.now();
  const seed = opts?.seed ?? 4242;
  const totalTarget = opts?.totalMutations ?? 600;
  const prng = new SeededPrng(seed);

  // Build valid cryptographic fixtures covering all 9 artifact kinds
  const founder = await generateP256KeyPair();
  const agent = await generateEd25519KeyPair();
  const steward = await generateEd25519KeyPair();
  const tBase = 1767000000000;

  const baseFiles = await makeTreeWithBlobs({
    "canon/spec.md": "# Bedstone SeedSpec\nCore cryptographic invariant.\n",
    "policies/rules.json": JSON.stringify({ quorum: 1, strict: true }),
  });
  const stageFiles = await makeTreeWithBlobs({
    "canon/spec.md": "# Bedstone SeedSpec\nProposed update via agent stage.\n",
    "policies/rules.json": JSON.stringify({ quorum: 1, strict: true }),
  });

  const incU: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: tBase,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers: {
        founder: {
          id: "founder",
          algorithm: "webauthn-es256",
          public_key: founder.publicKeyJwk,
          roles: ["promoter", "steward", "contributor", "approver", "observer"],
        },
        agent: {
          id: "agent",
          algorithm: "ed25519",
          public_key: agent.publicKeyJwk,
          roles: ["stage"],
          notBefore: tBase - 10_000,
          notAfter: tBase + 100_000,
        },
        steward: {
          id: "steward",
          algorithm: "ed25519",
          public_key: steward.publicKeyJwk,
          roles: ["steward", "contributor", "observer", "approver"],
          delegation: {
            allowedKinds: ["stage", "ticket_delta", "note", "alert"],
            maxTtlMs: 120_000,
            allowedPathPrefixes: ["canon/"],
            allowedTargetRefs: ["main"],
          },
        },
      },
      promotionQuorum: { k: 1, distinctFromAuthor: true },
      deviceBoundOnly: true,
      checkpointPolicy: { signerIds: ["steward"], k: 1 },
    },
    initial_tree: baseFiles.tree,
    tree_digest: baseFiles.treeDigest,
  };
  const incWebAuthnSig = await signArtifactWebAuthn(founder.privateKey, incU, {
    rpId: "bedstone.dev",
    signerId: "founder",
    origin: "https://bedstone.dev",
    signCount: 1,
  });
  const inc: SignedArtifact = { ...incU, signatures: [incWebAuthnSig] };
  const incDigestRes = await digestManifest(inc as unknown as Record<string, unknown>);
  if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
  const incDigest = incDigestRes.value;
  const bedstoneId = formatBedstoneId(incDigest);

  const stageU: StageManifestUnsigned = {
    format: 1,
    kind: "stage",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    stage_id: "stg-mut-1",
    base_commit: incDigest,
    parents: [incDigest],
    signed_at: tBase + 1000,
    tree: stageFiles.tree,
    tree_digest: stageFiles.treeDigest,
    summary: "Mutation fuzz base stage",
    ttl_ms: 60_000,
  };
  const stage: SignedArtifact = {
    ...stageU,
    signatures: [await mustSignEd25519(agent, "agent", stageU)],
  };
  const stageDigest = ((await digestManifest(stage as unknown as Record<string, unknown>)) as { ok: true; value: string }).value;

  const promoU: PromoteManifestUnsigned = {
    format: 1,
    kind: "promote",
    bedstone_id: bedstoneId,
    ref: "main",
    parents: [incDigest],
    policy_ref: incDigest,
    signed_at: tBase + 2000,
    stage_digest: stageDigest,
    tree_digest: stageFiles.treeDigest,
    message: "Promote valid stage",
  };
  const promo: SignedArtifact = {
    ...promoU,
    signatures: [
      await signArtifactWebAuthn(founder.privateKey, promoU, {
        rpId: "bedstone.dev",
        signerId: "founder",
        signCount: 2,
      }),
    ],
  };
  const promoDigest = ((await digestManifest(promo as unknown as Record<string, unknown>)) as { ok: true; value: string }).value;

  const commitU: CommitManifestUnsigned = {
    format: 1,
    kind: "commit",
    bedstone_id: bedstoneId,
    ref: "main",
    parents: [promoDigest],
    signed_at: tBase + 3000,
    tree: stageFiles.tree,
    tree_digest: stageFiles.treeDigest,
    message: "Direct promoter commit",
  };
  const commit: SignedArtifact = {
    ...commitU,
    signatures: [
      await signArtifactWebAuthn(founder.privateKey, commitU, {
        rpId: "bedstone.dev",
        signerId: "founder",
        signCount: 3,
      }),
    ],
  };
  const commitDigest = ((await digestManifest(commit as unknown as Record<string, unknown>)) as { ok: true; value: string }).value;

  const policyU: PolicyManifestUnsigned = {
    format: 1,
    kind: "policy",
    bedstone_id: bedstoneId,
    ref: "main",
    parents: [commitDigest],
    signed_at: tBase + 4000,
    policy: incU.policy,
    reason: "No-op rotation",
  };
  const policyArt: SignedArtifact = {
    ...policyU,
    signatures: [
      await signArtifactWebAuthn(founder.privateKey, policyU, {
        rpId: "bedstone.dev",
        signerId: "founder",
        signCount: 4,
      }),
    ],
  };

  const ticketU: TicketDeltaManifestUnsigned = {
    format: 1,
    kind: "ticket_delta",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [promoDigest],
    signed_at: tBase + 3100,
    ticket_id: "TKT-1",
    title: "Review ticket",
    status: "open",
    fields: { priority: "high" },
    comment: "Opened",
  };
  const ticket: SignedArtifact = {
    ...ticketU,
    signatures: [await mustSignEd25519(steward, "steward", ticketU)],
  };

  const noteU: NoteManifestUnsigned = {
    format: 1,
    kind: "note",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [promoDigest],
    signed_at: tBase + 3200,
    title: "Design note",
    body: "Important architecture context",
    tags: ["spec"],
  };
  const note: SignedArtifact = {
    ...noteU,
    signatures: [await mustSignEd25519(steward, "steward", noteU)],
  };

  const alertU: AlertManifestUnsigned = {
    format: 1,
    kind: "alert",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [promoDigest],
    signed_at: tBase + 3300,
    severity: "high",
    code: "DRIFT_CHECK",
    message: "Observer alert",
    target_digests: [promoDigest],
  };
  const alert: SignedArtifact = {
    ...alertU,
    signatures: [await mustSignEd25519(steward, "steward", alertU)],
  };

  const approvalU: ApprovalManifestUnsigned = {
    format: 1,
    kind: "approval",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [promoDigest],
    signed_at: tBase + 3400,
    target_digest: stageDigest,
    decision: "approved",
    comment: "Looks good",
  };
  const approval: SignedArtifact = {
    ...approvalU,
    signatures: [await mustSignEd25519(steward, "steward", approvalU)],
  };

  const allBlobs: Record<string, Uint8Array> = {
    ...baseFiles.blobs,
    ...stageFiles.blobs,
  };
  const blobStore = createMemoryBlobStore(allBlobs);

  // Build valid VerifiedRepoState after [inc, stage, promo] so we can test verifyArtifact against real state
  const baseRepoRes = await verifyRepository(
    {
      expectedBedstoneId: bedstoneId,
      artifacts: [inc, stage, promo].map((a) => ({ artifact: a })),
    },
    { ports: { blobs: blobStore }, mode: "offline", verifyBlobs: true },
  );
  if (!baseRepoRes.ok) {
    throw new Error("Base fixture failed verification: " + baseRepoRes.error.message);
  }
  const baseState: VerifiedRepoState = baseRepoRes.value;

  // Build valid NDJSON bundle
  const validBundleRes = await encodeBundle({
    artifacts: [inc, stage, promo, ticket, note, alert, approval],
    blobs: blobStore,
  });
  if (!validBundleRes.ok) {
    throw new Error("Base bundle encode failed: " + validBundleRes.error.message);
  }
  const validBundleStr = validBundleRes.value;
  const validBundleBytes = utf8Encode(validBundleStr);

  // Valid DER signature bytes from incWebAuthnSig
  const validDerRes = base64UrlToBytes(incWebAuthnSig.signature);
  if (!validDerRes.ok) throw new Error("valid DER decode failed");
  const validDerBytes = validDerRes.value;

  const sampleArtifacts: readonly { art: SignedArtifact; state: VerifiedRepoState | null }[] = [
    { art: inc, state: null },
    { art: stage, state: baseState },
    { art: promo, state: baseState },
    { art: commit, state: baseState },
    { art: policyArt, state: baseState },
    { art: ticket, state: baseState },
    { art: note, state: baseState },
    { art: alert, state: baseState },
    { art: approval, state: baseState },
  ];

  const bySurface: MutationFuzzReport["bySurface"] = {
    manifest: { tested: 0, failClosed: 0, acceptedTamper: 0, uncaughtExceptions: 0, errorCodes: {} },
    jcs: { tested: 0, failClosed: 0, acceptedTamper: 0, uncaughtExceptions: 0, errorCodes: {} },
    der: { tested: 0, failClosed: 0, acceptedTamper: 0, uncaughtExceptions: 0, errorCodes: {} },
    webauthn: { tested: 0, failClosed: 0, acceptedTamper: 0, uncaughtExceptions: 0, errorCodes: {} },
    bundle: { tested: 0, failClosed: 0, acceptedTamper: 0, uncaughtExceptions: 0, errorCodes: {} },
    blob: { tested: 0, failClosed: 0, acceptedTamper: 0, uncaughtExceptions: 0, errorCodes: {} },
    delegation: { tested: 0, failClosed: 0, acceptedTamper: 0, uncaughtExceptions: 0, errorCodes: {} },
    checkpoint: { tested: 0, failClosed: 0, acceptedTamper: 0, uncaughtExceptions: 0, errorCodes: {} },
  };
  const failures: MutationFailure[] = [];

  const recordOutcome = (
    index: number,
    surface: MutationSurface,
    strategy: string,
    res: Result<unknown, BedstoneError> | null,
    uncaught?: unknown,
  ) => {
    const bucket = bySurface[surface];
    bucket.tested++;
    if (uncaught !== undefined) {
      bucket.uncaughtExceptions++;
      failures.push({
        index,
        surface,
        strategy,
        detail: `Uncaught exception: ${uncaught instanceof Error ? `${uncaught.name}: ${uncaught.message}` : String(uncaught)}`,
      });
      return;
    }
    if (res === null || res.ok) {
      bucket.acceptedTamper++;
      failures.push({
        index,
        surface,
        strategy,
        detail: "Tampered input returned ok: true!",
      });
      return;
    }
    if (!VALID_ERROR_CODES.has(res.error.code)) {
      bucket.uncaughtExceptions++;
      failures.push({
        index,
        surface,
        strategy,
        detail: `Invalid BedstoneError code: ${String(res.error.code)}`,
      });
      return;
    }
    bucket.failClosed++;
    bucket.errorCodes[res.error.code] = (bucket.errorCodes[res.error.code] ?? 0) + 1;
  };

  const perSurface = Math.max(20, Math.floor(totalTarget / 8));
  let mutationIdx = 0;

  // ── Surface 1: Manifest mutations (structural + cryptographic tampering) ──
  for (let i = 0; i < perSurface; i++) {
    const idx = mutationIdx++;
    const sample = prng.pick(sampleArtifacts);
    const mutated = cloneJson(sample.art) as unknown as Record<string, unknown>;
    const strategyNum = prng.int(12);
    let strategy = "";

    try {
      switch (strategyNum) {
        case 0: {
          strategy = "delete-required-key";
          const keys = Object.keys(mutated).filter((k) =>
            ["format", "kind", "signed_at", "signatures", "bedstone_id", "parents", "policy_ref", "rp_id"].includes(k),
          );
          delete mutated[prng.pick(keys)];
          break;
        }
        case 1:
          strategy = "inject-extra-field"; {
            const extraKey = prng.pick(["evil", "extra_field", "__proto__", "constructor", "admin"]);
            Object.defineProperty(mutated, extraKey, {
              value: "injected",
              enumerable: true,
              writable: true,
              configurable: true,
            });
            break;
          }
        case 2:
          strategy = "tamper-signed-at";
          mutated["signed_at"] = prng.pick([-1, 0.5, Number.NaN, "1767000000000", (mutated["signed_at"] as number) + 1]);
          break;
        case 3:
          strategy = "tamper-format-version";
          mutated["format"] = prng.pick([0, 2, "1", null, -1]);
          break;
        case 4:
          strategy = "tamper-signature-byte";
          if (Array.isArray(mutated["signatures"]) && mutated["signatures"].length > 0) {
            const sig = mutated["signatures"][0] as Record<string, unknown>;
            const raw = base64UrlToBytes(String(sig["signature"]));
            sig["signature"] = raw.ok ? bytesToBase64Url(flipBit(raw.value, prng)) : "bad!!!";
          }
          break;
        case 5:
          strategy = "empty-signatures";
          mutated["signatures"] = [];
          break;
        case 6:
          strategy = "swap-signer-id";
          if (Array.isArray(mutated["signatures"]) && mutated["signatures"].length > 0) {
            (mutated["signatures"][0] as Record<string, unknown>)["signer_id"] = prng.pick(["ghost", "", "toString", "constructor", "__proto__", "valueOf"]);
          }
          break;
        case 7:
          strategy = "tamper-bedstone-id-or-rp-id";
          if (mutated["kind"] === "inception") {
            mutated["rp_id"] = prng.pick(["", "..evil", "evil.com", 123]);
          } else {
            mutated["bedstone_id"] = "bedstone:" + mutateHexString(incDigest, prng);
          }
          break;
        case 8:
          strategy = "tamper-parents-or-inception-forbidden";
          if (mutated["kind"] === "inception") {
            mutated["parents"] = [incDigest];
          } else {
            mutated["parents"] = [mutateHexString(incDigest, prng)];
          }
          break;
        case 9:
          strategy = "tamper-payload-post-signing";
          if ("message" in mutated) mutated["message"] = String(mutated["message"]) + "!";
          else if ("summary" in mutated) mutated["summary"] = String(mutated["summary"]) + "!";
          else if ("body" in mutated) mutated["body"] = String(mutated["body"]) + "!";
          else if ("comment" in mutated) mutated["comment"] = String(mutated["comment"]) + "!";
          else if ("reason" in mutated) mutated["reason"] = String(mutated["reason"]) + "!";
          else mutated["signed_at"] = (mutated["signed_at"] as number) + 7;
          break;
        case 10:
          strategy = "wrong-kind-or-type";
          mutated["kind"] = prng.pick(["unknown", "", null, 42]);
          break;
        default:
          strategy = "duplicate-signature-or-bad-alg";
          if (Array.isArray(mutated["signatures"]) && mutated["signatures"].length > 0) {
            (mutated["signatures"][0] as Record<string, unknown>)["algorithm"] = prng.pick(["rsa", "none", "hs256", ""]);
          }
          break;
      }

      const val = validateSignedArtifact(mutated);
      if (!val.ok) {
        recordOutcome(idx, "manifest", strategy, val);
      } else {
        const ver = await verifyArtifact(
          {
            artifact: mutated,
            state: sample.state,
            expectedBedstoneId: bedstoneId,
          },
          { ports: { blobs: blobStore }, mode: "offline", verifyBlobs: true },
        );
        recordOutcome(idx, "manifest", strategy, ver);
      }
    } catch (e) {
      recordOutcome(idx, "manifest", strategy, null, e);
    }
  }

  // ── Surface 2: JCS formatting & strict parser mutations ──
  const validJcs = ((canonicalizeJcs(inc) as { ok: true; value: string })).value;
  for (let i = 0; i < perSurface; i++) {
    const idx = mutationIdx++;
    const strategyNum = prng.int(9);
    let strategy = "";
    try {
      let res: Result<unknown, BedstoneError>;
      switch (strategyNum) {
        case 0:
          strategy = "insert-whitespace";
          res = parseStrictCanonicalJson(" " + validJcs);
          break;
        case 1:
          strategy = "trailing-newline";
          res = parseStrictCanonicalJson(validJcs + "\n");
          break;
        case 2:
          strategy = "swap-top-level-key-order";
          res = parseStrictCanonicalJson('{"z":1,"a":2}');
          break;
        case 3:
          strategy = "negative-zero-literal";
          res = parseStrictCanonicalJson('{"a":-0}');
          break;
        case 4:
          strategy = "non-canonical-number-exponent";
          res = parseStrictCanonicalJson('{"a":1.000}');
          break;
        case 5:
          strategy = "random-char-mutation-in-jcs"; {
            const pos = prng.int(validJcs.length);
            const ch = validJcs[pos]!;
            const mutated =
              validJcs.slice(0, pos) +
              (ch === " " ? "	" : ch === ":" ? " : " : " ") +
              validJcs.slice(pos + 1);
            res = parseStrictCanonicalJson(mutated);
            break;
          }
        case 6:
          strategy = "truncated-jcs";
          res = parseStrictCanonicalJson(validJcs.slice(0, prng.range(1, validJcs.length - 1)));
          break;
        case 7:
          strategy = "lone-surrogate-to-canonicalize";
          res = canonicalizeJcs({ bad: String.fromCharCode(prng.range(0xd800, 0xdfff)) });
          break;
        default:
          strategy = "non-finite-or-unsupported-to-canonicalize";
          res = canonicalizeJcs(
            prng.pick([
              { a: Number.NaN },
              { a: Number.POSITIVE_INFINITY },
              { a: Number.NEGATIVE_INFINITY },
              [undefined],
              new Date(),
              new Map(),
              123n,
            ]),
          );
          break;
      }
      recordOutcome(idx, "jcs", strategy, res);
    } catch (e) {
      recordOutcome(idx, "jcs", strategy, null, e);
    }
  }

  // ── Surface 3: ASN.1 DER signature mutations ──
  for (let i = 0; i < perSurface; i++) {
    const idx = mutationIdx++;
    const strategyNum = prng.int(8);
    let strategy = "";
    try {
      let mutBytes: Uint8Array;
      switch (strategyNum) {
        case 0:
          strategy = "der-truncate";
          mutBytes = truncateBytes(validDerBytes, prng);
          break;
        case 1:
          strategy = "der-append-trailing-bytes";
          mutBytes = extendBytes(validDerBytes, prng);
          break;
        case 2:
          strategy = "der-corrupt-header-or-length"; {
            mutBytes = new Uint8Array(validDerBytes);
            const idxByte = prng.pick([0, 1, 2, 3]);
            mutBytes[idxByte] = (mutBytes[idxByte]! ^ prng.range(1, 255)) & 0xff;
            break;
          }
        case 3:
          strategy = "der-non-minimal-zero-pad";
          mutBytes = new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]);
          break;
        case 4:
          strategy = "der-negative-integer";
          mutBytes = new Uint8Array([0x30, 0x06, 0x02, 0x01, prng.range(0x80, 0xff), 0x02, 0x01, 0x01]);
          break;
        case 5:
          strategy = "der-zero-component";
          mutBytes = prng.bool()
            ? new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01])
            : new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00]);
          break;
        case 6:
          strategy = "der-raw-p1363-rejected";
          mutBytes = prng.bytes(64);
          if (mutBytes[0] === 0x30) mutBytes[0] = 0x31;
          break;
        default: {
          strategy = "der-flip-bit-and-verify-webauthn";
          mutBytes = flipBit(validDerBytes, prng);
          // For single-bit flips inside r or s, DER structure may still parse,
          // so full fail-closed verification MUST reject via verifyWebAuthnAssertion!
          const ver = await verifyWebAuthnAssertion({
            authenticatorData: incWebAuthnSig.authenticator_data,
            clientDataJSON: incWebAuthnSig.client_data_json,
            signature: bytesToBase64Url(mutBytes),
            artifactDigest: incDigest,
            rpId: "bedstone.dev",
            allowedOrigins: ["https://bedstone.dev"],
            publicKey: founder.publicKeyJwk,
            deviceBoundOnly: true,
          });
          recordOutcome(idx, "der", strategy, ver);
          continue;
        }
      }
      const res = derToP1363Signature(mutBytes);
      recordOutcome(idx, "der", strategy, res);
    } catch (e) {
      recordOutcome(idx, "der", strategy, null, e);
    }
  }

  // ── Surface 4: WebAuthn clientDataJSON & authenticatorData mutations ──
  const validAuthData = (base64UrlToBytes(incWebAuthnSig.authenticator_data) as { ok: true; value: Uint8Array }).value;
  const validClientData = (base64UrlToBytes(incWebAuthnSig.client_data_json) as { ok: true; value: Uint8Array }).value;

  for (let i = 0; i < perSurface; i++) {
    const idx = mutationIdx++;
    const strategyNum = prng.int(10);
    let strategy = "";
    try {
      let mutSig = { ...incWebAuthnSig };
      switch (strategyNum) {
        case 0:
          strategy = "webauthn-flip-authdata-bit";
          mutSig.authenticator_data = bytesToBase64Url(flipBit(validAuthData, prng));
          break;
        case 1:
          strategy = "webauthn-truncate-authdata";
          mutSig.authenticator_data = bytesToBase64Url(truncateBytes(validAuthData, prng));
          break;
        case 2:
          strategy = "webauthn-clear-uv-flag"; {
            const ad = new Uint8Array(validAuthData);
            ad[32] = ad[32]! & ~0x04;
            mutSig.authenticator_data = bytesToBase64Url(ad);
            break;
          }
        case 3:
          strategy = "webauthn-clear-up-flag"; {
            const ad = new Uint8Array(validAuthData);
            ad[32] = ad[32]! & ~0x01;
            mutSig.authenticator_data = bytesToBase64Url(ad);
            break;
          }
        case 4:
          strategy = "webauthn-set-be-flag-under-deviceBoundOnly"; {
            const ad = new Uint8Array(validAuthData);
            ad[32] = ad[32]! | 0x08;
            mutSig.authenticator_data = bytesToBase64Url(ad);
            break;
          }
        case 5:
          strategy = "webauthn-wrong-origin"; {
            const cd = JSON.parse(new TextDecoder().decode(validClientData)) as Record<string, unknown>;
            cd["origin"] = prng.pick(["https://evil.com", "http://bedstone.dev", "https://bedstone.dev.evil.com", ""]);
            mutSig.client_data_json = bytesToBase64Url(utf8Encode(JSON.stringify(cd)));
            break;
          }
        case 6:
          strategy = "webauthn-wrong-type"; {
            const cd = JSON.parse(new TextDecoder().decode(validClientData)) as Record<string, unknown>;
            cd["type"] = prng.pick(["webauthn.create", "other", ""]);
            mutSig.client_data_json = bytesToBase64Url(utf8Encode(JSON.stringify(cd)));
            break;
          }
        case 7:
          strategy = "webauthn-wrong-challenge"; {
            const cd = JSON.parse(new TextDecoder().decode(validClientData)) as Record<string, unknown>;
            cd["challenge"] = bytesToBase64Url(prng.bytes(32));
            mutSig.client_data_json = bytesToBase64Url(utf8Encode(JSON.stringify(cd)));
            break;
          }
        case 8:
          strategy = "webauthn-flip-clientdata-bit";
          mutSig.client_data_json = bytesToBase64Url(flipBit(validClientData, prng));
          break;
        default:
          strategy = "webauthn-corrupt-base64url";
          mutSig.client_data_json = "not*valid+base64/==";
          break;
      }

      const res = await verifyWebAuthnAssertion({
        authenticatorData: mutSig.authenticator_data,
        clientDataJSON: mutSig.client_data_json,
        signature: mutSig.signature,
        artifactDigest: incDigest,
        rpId: "bedstone.dev",
        allowedOrigins: ["https://bedstone.dev"],
        publicKey: founder.publicKeyJwk,
        deviceBoundOnly: true,
      });
      recordOutcome(idx, "webauthn", strategy, res);
    } catch (e) {
      recordOutcome(idx, "webauthn", strategy, null, e);
    }
  }

  // ── Surface 5: NDJSON bundle mutations ──
  const validBundleLines = validBundleStr.trimEnd().split("\n");
  for (let i = 0; i < perSurface; i++) {
    const idx = mutationIdx++;
    const strategyNum = prng.int(9);
    let strategy = "";
    try {
      let mutBundle: Uint8Array;
      switch (strategyNum) {
        case 0:
          strategy = "bundle-bit-flip";
          mutBundle = flipBit(validBundleBytes, prng);
          break;
        case 1:
          strategy = "bundle-truncate";
          mutBundle = truncateBytes(validBundleBytes, prng);
          break;
        case 2:
          strategy = "bundle-swap-causal-records"; {
            // Swap causally ordered header/inception/stage/promote lines (indices 0..3)
            const lines = [...validBundleLines];
            const a = prng.int(3); // 0, 1, or 2
            const b = a + 1;
            const tmp = lines[a]!;
            lines[a] = lines[b]!;
            lines[b] = tmp;
            mutBundle = utf8Encode(lines.join("\n") + "\n");
            break;
          }
        case 3:
          strategy = "bundle-drop-header";
          mutBundle = utf8Encode(validBundleLines.slice(1).join("\n") + "\n");
          break;
        case 4:
          strategy = "bundle-duplicate-header";
          mutBundle = utf8Encode(validBundleLines[0] + "\n" + validBundleStr);
          break;
        case 5:
          strategy = "bundle-append-junk-line";
          mutBundle = utf8Encode(validBundleStr + '{"type":"bogus"}\n');
          break;
        case 6:
          strategy = "bundle-corrupt-blob-bytes-line"; {
            const lines = [...validBundleLines];
            const blobIdx = lines.findIndex((l) => l.includes('"type":"blob"'));
            if (blobIdx >= 0) {
              const rec = JSON.parse(lines[blobIdx]!) as Record<string, unknown>;
              const orig = base64UrlToBytes(String(rec["bytes_b64u"]));
              rec["bytes_b64u"] = orig.ok ? bytesToBase64Url(flipBit(orig.value, prng)) : "AA";
              lines[blobIdx] = (canonicalizeJcs(rec) as { ok: true; value: string }).value;
            }
            mutBundle = utf8Encode(lines.join("\n") + "\n");
            break;
          }
        case 7:
          strategy = "bundle-corrupt-artifact-digest-line"; {
            const lines = [...validBundleLines];
            const artIdx = lines.findIndex((l) => l.includes('"type":"artifact"'));
            if (artIdx >= 0) {
              const rec = JSON.parse(lines[artIdx]!) as Record<string, unknown>;
              rec["digest"] = mutateHexString(String(rec["digest"]), prng);
              lines[artIdx] = (canonicalizeJcs(rec) as { ok: true; value: string }).value;
            }
            mutBundle = utf8Encode(lines.join("\n") + "\n");
            break;
          }
        default:
          strategy = "bundle-invalid-utf8-prefix";
          mutBundle = new Uint8Array([0xff, 0xfe, ...validBundleBytes]);
          break;
      }

      const dec = await decodeBundle(mutBundle);
      if (!dec.ok) {
        recordOutcome(idx, "bundle", strategy, dec);
      } else {
        const ver = await verifyRepository(
          {
            expectedBedstoneId: bedstoneId,
            artifacts: dec.value.records.map((r) => ({
              rawJson: r.rawJson,
              expectedDigest: r.digest,
            })),
          },
          { ports: { blobs: dec.value.blobStore }, mode: "offline", verifyBlobs: true },
        );
        recordOutcome(idx, "bundle", strategy, ver);
      }
    } catch (e) {
      recordOutcome(idx, "bundle", strategy, null, e);
    }
  }

  // ── Surface 6: Blob byte tampering ──
  const blobKeys = Object.keys(allBlobs);
  for (let i = 0; i < perSurface; i++) {
    const idx = mutationIdx++;
    const targetSha = prng.pick(blobKeys);
    const origBytes = allBlobs[targetSha]!;
    const strategyNum = prng.int(4);
    let strategy = "";
    try {
      const tamperedMap: Record<string, Uint8Array> = { ...allBlobs };
      if (strategyNum === 0) {
        strategy = "blob-single-bit-flip";
        tamperedMap[targetSha] = flipBit(origBytes, prng);
      } else if (strategyNum === 1) {
        strategy = "blob-truncate";
        tamperedMap[targetSha] = truncateBytes(origBytes, prng);
      } else if (strategyNum === 2) {
        strategy = "blob-extend";
        tamperedMap[targetSha] = extendBytes(origBytes, prng);
      } else {
        strategy = "blob-missing";
        delete tamperedMap[targetSha];
      }

      const tamperedStore = createMemoryBlobStore(tamperedMap);
      const res = await verifyRepository(
        {
          expectedBedstoneId: bedstoneId,
          artifacts: [inc, stage, promo].map((a) => ({ artifact: a })),
        },
        { ports: { blobs: tamperedStore }, mode: "offline", verifyBlobs: true },
      );
      recordOutcome(idx, "blob", strategy, res);
    } catch (e) {
      recordOutcome(idx, "blob", strategy, null, e);
    }
  }

  // ── Surface 7: v0.2 Delegation certificate & delegated-ed25519 signature mutations ──
  const delegateKey = await generateEd25519KeyPair();
  const baseCertU: DelegationCertificateUnsigned = {
    format: FORMAT_VERSION,
    type: "delegation_cert",
    bedstone_id: bedstoneId,
    issuer_id: "steward",
    policy_ref: incDigest,
    delegate_id: "mut-delegate",
    delegate_algorithm: "ed25519",
    delegate_public_key: delegateKey.publicKeyBase64Url,
    allowed_kinds: ["stage", "ticket_delta", "note", "alert"],
    allowed_path_prefixes: ["canon/"],
    allowed_target_refs: ["main"],
    issued_at: tBase + 2500,
    not_before: tBase + 2500,
    not_after: tBase + 100_000,
    claims: { job: "mut-fuzz" },
  };
  const baseCertRes = await signDelegationCertificate(steward.privateKey, baseCertU);
  if (!baseCertRes.ok) throw new Error("Base delegation cert failed: " + baseCertRes.error.message);
  const baseDelegNoteU: NoteManifestUnsigned = {
    format: 1,
    kind: "note",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [promoDigest],
    signed_at: tBase + 3500,
    body: "Delegated mutation base note",
  };
  const baseDelegSigRes = await signArtifactWithDelegation(
    delegateKey.privateKey,
    baseCertRes.value,
    baseDelegNoteU,
  );
  if (!baseDelegSigRes.ok) throw new Error("Base delegated sig failed: " + baseDelegSigRes.error.message);
  const baseDelegArt: SignedArtifact = { ...baseDelegNoteU, signatures: [baseDelegSigRes.value] };

  for (let i = 0; i < perSurface; i++) {
    const idx = mutationIdx++;
    const strat = prng.int(12);
    let strategy = "";
    try {
      const mut = cloneJson(baseDelegArt) as unknown as Record<string, unknown>;
      const sigObj = (mut["signatures"] as Record<string, unknown>[])[0]!;
      const delObj = sigObj["delegation"] as Record<string, unknown>;
      const issuerSigObj = delObj["issuer_signature"] as Record<string, unknown>;

      if (strat === 0) {
        strategy = "deleg-sig-bitflip";
        const raw = base64UrlToBytes(String(sigObj["signature"]));
        if (raw.ok) sigObj["signature"] = bytesToBase64Url(flipBit(raw.value, prng));
      } else if (strat === 1) {
        strategy = "deleg-issuer-sig-bitflip";
        const raw = base64UrlToBytes(String(issuerSigObj["signature"]));
        if (raw.ok) issuerSigObj["signature"] = bytesToBase64Url(flipBit(raw.value, prng));
      } else if (strat === 2) {
        strategy = "deleg-claims-tamper";
        (delObj["claims"] as Record<string, string>)["job"] = "tampered-" + i;
      } else if (strat === 3) {
        strategy = "deleg-claims-proto-key";
        delObj["claims"] = { [prng.pick(["__proto__", "constructor", "prototype"])]: "x" };
      } else if (strat === 4) {
        strategy = "deleg-small-order-pubkey";
        const hex = prng.pick(ED25519_LOW_ORDER_HEX);
        delObj["delegate_public_key"] = bytesToBase64Url(
          (hexToBytes(hex) as { ok: true; value: Uint8Array }).value,
        );
      } else if (strat === 5) {
        strategy = "deleg-nested-issuer-sig";
        issuerSigObj["algorithm"] = "delegated-ed25519";
        issuerSigObj["delegation"] = cloneJson(baseCertRes.value);
      } else if (strat === 6) {
        strategy = "deleg-forbidden-allowed-kind";
        delObj["allowed_kinds"] = [prng.pick(["promote", "policy", "commit", "approval"])];
      } else if (strat === 7) {
        strategy = "deleg-ttl-exceed";
        delObj["not_after"] = Number(delObj["not_before"]) + 500_000;
      } else if (strat === 8) {
        strategy = "deleg-cross-repo";
        delObj["bedstone_id"] = formatBedstoneId(prng.hex(64));
      } else if (strat === 9) {
        strategy = "deleg-proto-issuer-id";
        const pk = prng.pick(["__proto__", "constructor", "toString", "valueOf"]);
        delObj["issuer_id"] = pk;
        issuerSigObj["signer_id"] = pk;
      } else if (strat === 10) {
        strategy = "deleg-delete-required-field";
        const f = prng.pick(["type", "bedstone_id", "issuer_id", "delegate_id", "delegate_public_key", "allowed_kinds", "issuer_signature"]);
        delete delObj[f];
      } else {
        strategy = "deleg-extra-unknown-field";
        delObj["evil_field"] = prng.hex(8);
      }

      const res = await verifyArtifact(
        { artifact: mut, state: baseState, expectedBedstoneId: bedstoneId },
        { ports: { blobs: blobStore }, mode: "offline", verifyBlobs: true },
      );
      recordOutcome(idx, "delegation", strategy, res);
    } catch (e) {
      recordOutcome(idx, "delegation", strategy, null, e);
    }
  }

  // ── Surface 8: v0.2 SignedCheckpoint & PinnedCheckpoint mutations ──
  const cpUres = await buildUnsignedCheckpoint(baseState, {
    checkpointVersion: 2,
    prevCheckpointDigest: "1".repeat(64),
    signedAt: tBase + 4000,
    includeOpenStagesDigest: true,
  });
  if (!cpUres.ok) throw new Error("Base checkpoint build failed: " + cpUres.error.message);
  const cpSignedRes = await signCheckpoint(cpUres.value, "steward", steward.privateKey);
  if (!cpSignedRes.ok) throw new Error("Base checkpoint sign failed: " + cpSignedRes.error.message);
  const baseCp: SignedCheckpoint = cpSignedRes.value;
  const baseCpDigestRes = await computeCheckpointDigest(baseCp);
  if (!baseCpDigestRes.ok) throw new Error("Base checkpoint digest failed");
  const basePin: PinnedCheckpoint = {
    bedstoneId,
    checkpointVersion: 2,
    checkpointDigest: baseCpDigestRes.value,
    activePolicyDigest: cpUres.value.active_policy_digest,
    refs: cpUres.value.refs,
    permanentNonBranchCount: cpUres.value.permanent_non_branch_count,
    permanentNonBranchDigest: cpUres.value.permanent_non_branch_digest,
  };

  for (let i = 0; i < perSurface; i++) {
    const idx = mutationIdx++;
    const strat = prng.int(12);
    let strategy = "";
    try {
      const mutCp = cloneJson(baseCp) as unknown as Record<string, unknown>;
      let pin: PinnedCheckpoint | undefined = basePin;
      if (strat === 0) {
        strategy = "cp-sig-bitflip";
        const s0 = (mutCp["signatures"] as Record<string, unknown>[])[0]!;
        const raw = base64UrlToBytes(String(s0["signature"]));
        if (raw.ok) s0["signature"] = bytesToBase64Url(flipBit(raw.value, prng));
      } else if (strat === 1) {
        strategy = "cp-tamper-refs";
        (mutCp["refs"] as Record<string, string>)["main"] = prng.hex(64);
      } else if (strat === 2) {
        strategy = "cp-proto-ref-key";
        Object.defineProperty(
          mutCp["refs"] as Record<string, string>,
          prng.pick(["__proto__", "constructor", "toString"]),
          { value: prng.hex(64), enumerable: true, writable: true, configurable: true },
        );
      } else if (strat === 3) {
        strategy = "cp-tamper-perm-count";
        mutCp["permanent_non_branch_count"] = Number(mutCp["permanent_non_branch_count"]) + prng.range(1, 5);
      } else if (strat === 4) {
        strategy = "cp-tamper-perm-digest";
        mutCp["permanent_non_branch_digest"] = prng.hex(64);
      } else if (strat === 5) {
        strategy = "cp-rollback-pin";
        pin = { ...basePin, checkpointVersion: 3, checkpointDigest: prng.hex(64) };
      } else if (strat === 6) {
        strategy = "cp-equivocation-pin";
        pin = { ...basePin, checkpointVersion: 2, checkpointDigest: prng.hex(64) };
      } else if (strat === 7) {
        strategy = "cp-broken-prev-digest-pin";
        pin = { ...basePin, checkpointVersion: 1, checkpointDigest: prng.hex(64) };
      } else if (strat === 8) {
        strategy = "cp-wrong-pin-bedstone-id";
        pin = { ...basePin, bedstoneId: formatBedstoneId(prng.hex(64)) };
      } else if (strat === 9) {
        strategy = "cp-empty-signatures";
        mutCp["signatures"] = [];
      } else if (strat === 10) {
        strategy = "cp-delete-field";
        const f = prng.pick(["type", "bedstone_id", "checkpoint_version", "policy_ref", "active_policy_digest", "refs", "permanent_non_branch_digest", "permanent_non_branch_count"]);
        delete mutCp[f];
      } else {
        strategy = "cp-bad-version";
        mutCp["checkpoint_version"] = prng.pick([0, -1, 1.5, "2", null]);
      }

      const res = await verifyCheckpoint(
        { checkpoint: mutCp, state: baseState, ...(pin ? { pinnedCheckpoint: pin } : {}) },
        { mode: "offline" },
      );
      recordOutcome(idx, "checkpoint", strategy, res);
    } catch (e) {
      recordOutcome(idx, "checkpoint", strategy, null, e);
    }
  }

  const elapsedMs = round2(performance.now() - t0);
  const passed = failures.length === 0;
  return {
    seed,
    totalMutations: mutationIdx,
    bySurface,
    failures,
    elapsedMs,
    passed,
  };
}

export function formatMutationReport(report: MutationFuzzReport): string {
  const rows = (Object.keys(report.bySurface) as MutationSurface[]).map((s) => {
    const b = report.bySurface[s];
    const topCodes = Object.entries(b.errorCodes)
      .sort((a, b2) => b2[1] - a[1])
      .map(([c, n]) => `${c}(${n})`)
      .join(", ");
    return [
      s,
      String(b.tested),
      String(b.failClosed),
      String(b.acceptedTamper),
      String(b.uncaughtExceptions),
      topCodes,
    ];
  });
  const lines = [
    `### Mutation & Fail-Closed Fuzzer`,
    `Seed: ${report.seed} | Total Mutations: ${report.totalMutations} | Failures: ${report.failures.length} | Time: ${report.elapsedMs} ms | Status: ${report.passed ? "PASS (100% fail-closed)" : "FAIL"}`,
    "",
    formatMarkdownTable(
      ["Surface", "Tested", "Fail-Closed", "Accepted", "Uncaught", "BedstoneError Breakdown"],
      rows,
      ["left", "right", "right", "right", "right", "left"],
    ),
  ];
  if (report.failures.length > 0) {
    lines.push("", "Failures:");
    for (const f of report.failures.slice(0, 10)) {
      lines.push(`- #${f.index} [${f.surface}/${f.strategy}]: ${f.detail}`);
    }
  }
  return lines.join("\n");
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const seed = parseCliFlagInt(process.argv, "seed", 4242);
  const mutations = parseCliFlagInt(process.argv, "mutations", 600);
  const asJson = hasCliFlag(process.argv, "json");
  const report = await runMutationFuzz({ seed, totalMutations: mutations });
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatMutationReport(report));
  }
  if (!report.passed) {
    process.exit(1);
  }
}
