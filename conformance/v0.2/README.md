# Bedstone v0.2 Protocol Conformance Suite (`conformance/v0.2/`)

This directory contains the versioned, language-agnostic conformance suite for **Bedstone Protocol v0.2** (`format: 1`).

## Foundational Goal: Independent Implementability

Two independent implementations (TypeScript, Rust, Go, etc.) given identical repository history, protocol version, trust anchors (`expectedId`, `pinnedCheckpoint`), verification mode, bounds, and explicit evaluation timestamp (`asOfMs`) **MUST** reach identical factual conclusions on:

1. **Bundle & Artifact Validity (`verify`):** RFC 8785 JCS canonicalization, SHA-256 artifact/tree/blob digests, Ed25519 signature verification (including small-order torsion point rejection), V0–V6 causal & policy-head rules, self-authorization prevention, 1-hop delegation attenuation, and monotonic emergency revocation.
2. **Approval Gate Readiness (`gates`):** Governing active policy evaluation, `distinctFromAuthor` (including delegated issuer + delegate), log-order latest-decision-wins rejection/re-approval (F-1), and WebAuthn/device-bound requirements.
3. **GC-Safe Checkpoints & Client Pinning (`checkpoint`):** Monotonic `checkpoint_version`, `prev_checkpoint_digest`, `refs` equality, log-ordered `permanent_non_branch_digest` (excluding GC-able unpromoted stages), witness quorum, and rollback/omission/reordering detection.
4. **Deterministic Explanations (`explain`, `schemaVersion: 1`):** Open-stage evaluation, immutable historical promotion/commit provenance (unaffected by later policy changes), signed decisions (including `target_unavailable` when a target stage is absent from history, without fabricating why it is absent), bounded RFC 6901 JSON Pointer diffs, bounded UTF-8 text patches, binary detection, metadata-only evidence gaps, and factual `nextActions`.
5. **Actionable Promotion Errors (`promote_error`):** Enriched `QuorumNotMet` detail (`stageDigest`, `evaluatedPolicy`, `unmetGates`, `nextActions`) returned without executing side effects or extra writes.

## Directory Layout

- `vectors.json` — Machine-readable manifest (`schemaVersion: 1`, `protocolVersion: "0.2"`) listing all 60 conformance vectors with fixed inputs and exact expected JSON conclusions.
- `fixtures/*.ndjson` — 35 static, self-contained canonical NDJSON bundles, including all 11 official refund & checkpoint fixtures (`base`, `staged`, `gated`, `blocked`, `blocked-gc`, `approved`, `promoted`, `promoted-gc`, `rejected`, `rejected-gc`, `checkpointed`) plus fixed positive and negative security/lifecycle fixtures.

## Vector Evaluation Specification

Each entry in `vectors.json` has:

```json
{
  "id": "stable-kebab-case-id",
  "category": "verify | gates | checkpoint | explain | promote_error",
  "description": "Human-readable description",
  "fixture": "fixtures/<name>.ndjson",
  "input": { ... },
  "expected": { "ok": true | false, ... }
}
```

### Normative Evaluation Rules for Implementers

1. **Bundle Decoding & Verification (`category: "verify"`):**
   - Decode the fixture strictly as newline-delimited RFC 8785 JCS JSON. Reject non-canonical JSON lines, mismatched artifact digests, or mismatched blob sizes/SHA-256 hashes.
   - Verify the ordered artifact log from inception in `input.mode` (`"offline"` or `"live"`) against `input.expectedId` (if supplied) and all referenced blobs.
   - If `input.requireCheckpoint` is `true`, also verify the trailing signed checkpoint record in `input.mode`.
   - When `expected.ok` is `false`, fail closed and return `expected.errorCode`.

2. **Gate Evaluation (`category: "gates"`):**
   - After verifying the bundle, evaluate all applicable `ApprovalGate` rules from the repository's `activePolicy` for `input.subject` (stage digest) targeting `input.targetRef` at explicit `input.asOfMs`.
   - Preserve policy gate order. Count at most one effective approval per distinct canonical public key fingerprint; invalidate any approval followed in log order (`seq`) by a matching-scope or unscoped rejection from the same key; a later approval (`seq > rej.seq`) supersedes an earlier rejection.

3. **Checkpoint Verification (`category: "checkpoint"`):**
   - Verify the bundle's artifact log and blobs first, then verify the trailing signed checkpoint against the verified repository state and optional `input.pinnedCheckpoint`.
   - Enforce monotonic `checkpoint_version`, matching `prev_checkpoint_digest` on consecutive versions, `refs` ancestry, and prefix extension of log-ordered `permanent_non_branch_digest`.

4. **Deterministic `explain` (`category: "explain"`, `schemaVersion: 1`):**
   - **Subject resolution:** Resolve exact 64-hex artifact digest first; else exact mutable ref name (recording `subject.requestedRef`); else unambiguous 4–63 hex prefix; otherwise fail closed with `BindingMismatch` (or `InvalidManifest` if empty/ambiguous).
   - **Trust anchor:** If `input.expectedId` is supplied and does not equal `state.bedstoneId`, fail closed with `DigestMismatch` (matching V0 inception identity pinning). Otherwise set `basis.expectedIdMatched = true` (or `null` if omitted).
   - **Open stage status precedence (deterministic):**
     1. `promoted` (evaluated as immutable `historical_promotion` using the promotion's governing policy at promotion time and `maxSeq = promote.seq`; `nextActions: []`)
     2. `superseded` -> `nextActions: [{ kind: "restage", ref, head }]`
     3. `expired` (`stage.ttlMs !== undefined && stage.signedAt + stage.ttlMs <= asOfMs`) -> `nextActions: [{ kind: "restage", ref, head }]`
     4. `head_advanced` (`head !== stage.baseCommit`) -> `nextActions: [{ kind: "restage", ref, head }]`
     5. `rejected` (unsatisfied gate with active rejection, or ungated stage with active rejection and insufficient approvals) -> `nextActions: []`
     6. `awaiting_approval` (one or more unsatisfied applicable gates) -> `nextActions: missingScopes.map(scope => ({ kind: "request_approval", scope }))`
     7. `ready_to_promote` -> `nextActions: [{ kind: "promote", stageDigest }]`
   - **Historical promotion & commit immutability:** Always evaluate against `policyAtArtifact[digest]` and `maxSeq = entry.seq` with `basis.head = entry.digest`. Later policy updates or commits MUST NOT alter any field of a historical promotion's `ExplainResult`.
   - **Signed decision (`kind: "approval"`):** When `target_digest` is absent from verified history, return `status: "target_unavailable"`, `changes: []`, an explicit `target_unavailable` entry in `evidenceGaps` without speculating on why the target is absent, and `decision.survivingRef` showing bounded surviving files on `main` if present.
   - **Bounded diffs & ordering:**
     - Diff file paths in RFC 8785 UTF-16 code unit order.
     - Always verify blob byte length and SHA-256 against the verified `FileTree` entry before decoding; fail closed with `DigestMismatch` on mismatch.
     - Binary detection: a blob is binary iff it contains a `0x00` byte or fails strict UTF-8 decoding.
     - JSON files (`*.json`, size `<= maxJsonBytes`, default 65,536 bytes, nesting depth `<= 32`): emit RFC 6901 JSON Pointer diffs (`~` -> `~0`, `/` -> `~1`) with object keys sorted by UTF-16 code units.
     - UTF-8 text files (`<= maxTextPatchBytes`, default 16,384 bytes): emit a bounded unified hunk (`@@ -s,c +s,c @@`, up to 3 context lines) after trimming common prefix/suffix lines.
     - Unavailable/metadata-only blobs: emit `omittedReason: "blob_unavailable"` and a corresponding `evidenceGaps` entry.
     - Enforce `maxChanges` (default 256) and set `truncated: true` whenever any bound omits or caps output.
   - **Terminal rendering:** Human-readable terminal views MUST be rendered strictly from the `ExplainResult` JSON object without querying external state.

5. **Enriched Promotion Errors (`category: "promote_error"`):**
   - Verify the base fixture, then verify `input.candidateArtifact` incrementally against the verified state.
   - Assert `expected.errorCode === "QuorumNotMet"` and exact structural match on `stageDigest`, `evaluatedPolicy`, `unmetGates`, and `nextActions`.

## Running the Reference Runner

```sh
# Node 24+
corepack pnpm test:conformance

# Bun 1.4+
bun scripts/run-conformance.mjs
```

Both runtimes execute all 60 vectors against `@bedstone/core`, `@bedstone/cli` (`--json`), and the pure terminal renderer, verifying exact cross-layer and cross-runtime parity.
