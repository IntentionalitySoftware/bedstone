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

- `vectors.json` — Machine-readable manifest (`schemaVersion: 1`, `protocolVersion: "0.2"`) listing all 83 conformance vectors with fixed inputs and exact expected JSON conclusions.
- `fixtures/*.ndjson` — 53 static, self-contained canonical NDJSON bundles, including all 11 official refund & checkpoint fixtures (`base`, `staged`, `gated`, `blocked`, `blocked-gc`, `approved`, `promoted`, `promoted-gc`, `rejected`, `rejected-gc`, `checkpointed`) plus fixed positive and negative security/lifecycle fixtures.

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
   - When no gate applies, `gates` is empty and the ungated rejection rule under "Approvals and promotions" decides `rejected` and `ungatedRejectionDigests`. `ready` is `true` only when every applicable gate is satisfied and the stage is not rejected. It does not consider expiry or the ref head.
   - Preserve policy gate order. Count at most one effective approval per distinct canonical public key fingerprint; invalidate any approval followed in log order (`seq`) by a matching-scope or unscoped rejection from the same key; a later approval (`seq > rej.seq`) supersedes an earlier rejection.

3. **Checkpoint Verification (`category: "checkpoint"`):**
   - Verify the bundle's artifact log and blobs first, then verify the trailing signed checkpoint against the verified repository state and optional `input.pinnedCheckpoint`.
   - Enforce monotonic `checkpoint_version`, matching `prev_checkpoint_digest` on consecutive versions, `refs` ancestry, and prefix extension of log-ordered `permanent_non_branch_digest`.

4. **Deterministic `explain` (`category: "explain"`, `schemaVersion: 1`):**
   - **Subject resolution:** Resolve exact 64-hex artifact digest first; else exact mutable ref name (recording `subject.requestedRef`); else unambiguous 4–63 hex prefix; otherwise fail closed with `BindingMismatch` (or `InvalidManifest` if empty/ambiguous). A ref name that is also a prefix of another artifact's digest is ambiguous. A subject of 64 lowercase hex characters is always a digest, never a ref name.
   - **Trust anchor:** If `input.expectedId` is supplied and does not equal `state.bedstoneId`, fail closed with `DigestMismatch` (matching V0 inception identity pinning). Otherwise set `basis.expectedIdMatched = true` (or `null` if omitted).
   - **Open stage status precedence (deterministic):**
     1. `promoted` (evaluated as immutable `historical_promotion` using the promotion's governing policy at promotion time and `maxSeq = promote.seq`; `nextActions: []`)
     2. `superseded` -> `nextActions: [{ kind: "restage", ref, head }]`
     3. `expired` (`stage.ttlMs !== undefined && stage.signedAt + stage.ttlMs <= asOfMs`) -> `nextActions: [{ kind: "restage", ref, head }]`
     4. `head_advanced` (the target ref exists and `head !== stage.baseCommit`) -> `nextActions: [{ kind: "restage", ref, head }]`
     5. `rejected` (unsatisfied gate with active rejection, or ungated stage that the ungated rejection rule below rejects) -> `nextActions: []`
     6. `awaiting_approval` (one or more unsatisfied applicable gates) -> `nextActions: missingScopes.map(scope => ({ kind: "request_approval", scope }))`
     7. `ready_to_promote` -> `nextActions: [{ kind: "promote", stageDigest }]`
   - **Historical promotion & commit immutability:** Always evaluate against `policyAtArtifact[digest]` and `maxSeq = entry.seq` with `basis.head = entry.digest`. Later policy updates or commits MUST NOT alter any field of a historical promotion's `ExplainResult`.
   - **Signed decision (`kind: "approval"`):** When `target_digest` is absent from verified history, return `status: "target_unavailable"`, `changes: []`, an explicit `target_unavailable` entry in `evidenceGaps` without speculating on why the target is absent, and `decision.survivingRef` showing bounded surviving files on `main` if present.
   - **Bounded diffs & ordering:**
     - Diff file paths in RFC 8785 UTF-16 code unit order.
     - Always verify blob byte length and SHA-256 against the verified `FileTree` entry before decoding; fail closed with `DigestMismatch` on mismatch.
     - Binary detection: a blob is binary iff it contains a `0x00` byte or fails strict UTF-8 decoding.
     - JSON files (`*.json`, size `<= maxJsonBytes`, default 65,536 bytes, nesting depth `<= 32`): emit RFC 6901 JSON Pointer diffs (`~` -> `~0`, `/` -> `~1`) with object keys sorted by UTF-16 code units. Treat a file as text instead when parsing would alter it (see "JSON that parsing would alter" below).
     - File modes: when a file's mode changes, emit `beforeMode` and `afterMode` on each of its changes. An absent side counts as `100644` and its member is omitted. A change of mode alone carries both hashes and modes, with no `pointer`, `patch`, or `omittedReason`.
     - UTF-8 text files (`<= maxTextPatchBytes`, default 16,384 bytes): emit a bounded unified hunk (`@@ -s,c +s,c @@`, up to 3 context lines) after trimming common prefix/suffix lines.
     - Unavailable/metadata-only blobs: emit `omittedReason: "blob_unavailable"` and a corresponding `evidenceGaps` entry.
     - Enforce `maxChanges` (default 256) and set `truncated: true` whenever any bound omits or caps output.
   - **Terminal rendering:** Human-readable terminal views MUST be rendered strictly from the `ExplainResult` JSON object without querying external state. Signed text is untrusted: views MUST escape C0 and C1 control characters, DEL, and Unicode bidirectional controls, so that no artifact can move the cursor, hide output, or forge a status line.

5. **Enriched Promotion Errors (`category: "promote_error"`):**
   - Verify the base fixture, then verify `input.candidateArtifact` incrementally against the verified state.
   - Assert `expected.errorCode === "QuorumNotMet"` and exact structural match on `stageDigest`, `evaluatedPolicy`, `unmetGates`, and `nextActions`.

## Implementation Details

These rules settle points that the sections above leave open. They were found by building the independent verifier in [`reference/rust-verifier`](../../reference/rust-verifier/README.md) and confirmed against `@bedstone/core`. The 83 vectors do not exercise all of them.

### Digests and signed bytes

- An artifact digest is the SHA-256 of the JCS manifest without its `signatures` member. A checkpoint digest is computed the same way. A delegation certificate digest omits `issuer_signature` instead. No domain-separation prefix is added.
- `tree_digest` is the SHA-256 of the JCS file tree. `permanent_non_branch_digest` is the SHA-256 of the JCS array of `ticket_delta`, `note`, `alert`, and `approval` digests in log order.
- Digests are written as 64 lowercase hex characters.
- An Ed25519 signature covers the 64 ASCII characters of the hex digest. A WebAuthn `challenge` is the unpadded base64url encoding of the 32 raw digest bytes.
- When the shortest decimal form of a number is an exact tie, RFC 8785 rounds to even. For example, `1424953923781206.25` serializes as `1424953923781206.2`. Some standard formatters round up.

### Bundle decoding

- The header comes first and the optional checkpoint last. Artifact records are in log order. Blob records may appear anywhere between and may repeat. One trailing newline is allowed.
- A blank line, or a record that is valid JSON but not canonical, fails with `DigestMismatch`. Invalid JSON, unknown members, and schema violations fail with `InvalidManifest`.
- Validate each manifest or checkpoint against its schema before comparing its digest.
- `null` never stands in for an absent optional member. Only `ticket_delta.fields` values may be `null`.

### Schema rules

- `protectedRefs`, when present, must include `main` and `policy`. Both are protected even when it is absent.
- A `policy` artifact may target only `main` or `policy`.
- A `ticket_delta` needs at least one of `title`, `status`, `fields`, `linked_digests`, or `comment`.
- `ttl_ms` and the delegation TTL limits range from 1 to 31,536,000,000 ms (one year).
- String length limits count UTF-16 code units, so a character outside the Basic Multilingual Plane counts as two.
- Each `allowed_origins` entry must be a serialized origin whose host is `rp_id` or a subdomain of it: lowercase, with no path and no default port. Plain HTTP is allowed only for `localhost`. A host whose last label is numeric must be a canonical dotted-quad IPv4 address.
- `prev_checkpoint_digest` is required when `checkpoint_version` is greater than 1 and forbidden otherwise.

### Signatures and keys

- Every signature on an artifact must verify and be authorized. One invalid, unregistered, or under-privileged signature rejects the artifact even if the others meet the quorum.
- `webauthn-es256` signatures must be strict ASN.1 DER. IEEE P1363 signatures fail with `InvalidManifest`.
- Client data that is not a JSON object, or authenticator data shorter than 37 bytes, fails with `InvalidManifest`. One leading UTF-8 byte-order mark in client data is ignored.
- A repository-wide `deviceBoundOnly` rejects backup-eligible WebAuthn keys on every artifact and checkpoint. It does not reject Ed25519 signatures there, but approvals it governs must use WebAuthn.
- `notBefore` and `notAfter` are inclusive. A signer is revoked when `revoked` is `true` or `revokedAt` is at or before the evaluation time.
- `SelfAuthorization` takes precedence over `KeyRevoked`, `KeyExpired`, and `InsufficientRole` when a policy signer relies on authority that the new policy grants or restores to it.

### Roles, paths, and quorums

- Default roles, when the policy does not override them:

| Action | Roles |
| --- | --- |
| Promotion, policy update, or commit to a protected ref | `promoter` |
| Commit to an unprotected ref | `contributor`, `steward`, `promoter` |
| `stage` | `stage`, `contributor`, `steward`, `promoter` |
| `note`, `ticket_delta` | `contributor`, `steward`, `promoter` |
| `alert` | `observer`, `steward`, `promoter` |
| `approval`, and approvals that count toward a gate | `approver`, `promoter` |

- `policyQuorum` defaults to `promotionQuorum`. `checkpointPolicy.k` defaults to 1.
- `kindRoles` overrides the defaults for `stage`, `note`, `ticket_delta`, `alert`, and `approval`. A policy with an entry for `inception`, `policy`, `promote`, `commit`, or any other name fails with `InvalidManifest`.
- `promotionQuorum.roles` and `policyQuorum.roles` override the default for promotions and policy updates. Direct commits use `commitRolesByRef` instead. A direct commit to a gated ref fails with `InsufficientRole`.
- Path prefixes match whole segments: `a` covers `a` and `a/b`, but not `a.json`. In `pathRules`, the prefix `a/` does not cover a file named `a`. In delegation prefixes the trailing slash is ignored, so it does.
- An emergency revocation needs every signer to hold a role from `emergencyRevocation.roles` or the policy quorum. It passes when either group alone reaches its own `k`. The two groups are not added together.
- A certificate must restate every limit its issuer's delegation authority carries, and may only narrow it.

### Approvals and promotions

- A signer without `approvalScopes` cannot approve any scope.
- An unscoped rejection vetoes every scope. An unscoped approval satisfies no gate, but can count toward `promotionQuorum`.
- A decision counts only if its signer is eligible for the gate. For example, an Ed25519 rejection has no effect on a gate that requires WebAuthn.
- A promotion is judged only on the approvals listed in its `approval_digests`. Matching rejections in the log always count. Signer eligibility is evaluated at the promotion's `signed_at`.
- A gated promotion that satisfies its gates still needs `promotionQuorum`, counted from its own signatures. If the policy sets `approvalGateExecutorRoles`, one signer with such a role is enough instead.
- A gate without `refs` applies to every protected ref.
- A stage with `ttl_ms` expires at `stage.signed_at + stage.ttl_ms`. A promotion whose `signed_at` is at or after that time fails with `BindingMismatch`, offline and live. The host clock plays no part, so a promotion signed in time stays valid forever.
- A stage can be promoted once. A second `promote` of the same `stage_digest` fails with `BindingMismatch`, whatever its ref or parents. To land the same tree on another ref, sign another stage.
- When a ref has moved, `HeadMismatch` takes precedence over both of these failures.

#### Ungated rejections

When no gate applies to the target ref, a stage has one implicit unscoped gate that uses the `k`, `roles`, and `distinctFromAuthor` of `promotionQuorum`. `verify`, `gates`, and `explain` must all use it:

- A signer counts only if they hold both a promotion role (`promotionQuorum.roles`) and an approval role (`kindRoles.approval` or its default), and are eligible at the evaluation time. An approver without a promotion role cannot reject.
- Scoped decisions are ignored.
- Each key's latest decision in log order wins. `signed_at` does not order decisions, and a rejection signed before the stage counts. An approval signed before the stage does not.
- The stage is rejected while at least one rejection is active and fewer than `k` eligible signers approve. Every logged approval counts here, including those the promotion does not cite.
- Promoting a rejected stage fails with `QuorumNotMet`, with empty `unmetGates` and `nextActions`. A stage with no active rejection needs no approvals under this rule.

#### Host expiry

A host may discard an unpromoted stage before its portable expiry. `@bedstone/cloudflare` collects one at `min(signed_at, ingested_at) + ttl_ms`, so an author cannot extend a stage's life with a future `signed_at`. This is a storage decision, not a protocol conclusion. `verify` and `explain` always use `signed_at + ttl_ms`.

### Live mode

All 83 vectors run in `offline` mode. `live` mode adds these checks against the host clock:

- An artifact signed more than 300,000 ms ahead of the clock fails with `BindingMismatch`.
- Signers and delegation certificates must be valid both at the signing time and now. This includes approvers whose decisions a promotion relies on.
- Every artifact must cite the policy that is active at its position in the log.
- A `prev_ticket_delta` that is not the ticket's latest delta fails with `HeadMismatch`. Offline, it only has to name an earlier delta of the same ticket.

### Checkpoints

- A checkpoint whose `refs` differ from the verified refs fails with `BindingMismatch`. A wrong permanent count or digest fails with `DigestMismatch`.
- Against a pin, an older version or a ref that does not descend from its pinned head fails with `HeadMismatch`. A different checkpoint at the pinned version, or a broken `prev_checkpoint_digest` link, fails with `BindingMismatch`.

### `explain`

- A stage is `superseded` when a later promotion of another stage has this stage's `base_commit` as its first parent and lands on this stage's `target_ref`, or on any ref if the stage names none. Reusing a `stage_id` has no effect.
- When the target ref does not exist yet, promotion creates it. `basis.head` is absent and `basis.headMatchesBase` is `false`, but the stage is not `head_advanced`. The remaining status rules apply as usual.
- `decision.survivingRef` shows the target stage's ref, or `main` if that ref does not exist.
- An alert's `resolvedByDigest` names the latest alert that resolves it. `revokedSignerIds` includes signers with a `revokedAt` in the future.
- An artifact kind that carries no tree inherits the tree of its first parent. This decides the `before` side of a diff when `base_commit` names such an artifact.
- `basis.policySignerIds` lists the signers of the governing policy artifact, not the signers registered in it.
- `rejectionDigests` lists every active rejection in log order, including repeats by one signer. `approvalDigests` lists each approval artifact once.
- An empty side of a text hunk starts at line 1, so an added file begins `@@ -1,0 +1,n @@`. `diff -u` prints 0 there.
- Each bound must be a positive safe integer, otherwise `explain` fails with `InvalidManifest`.
- `*.json` matches without regard to case. Nesting depth counts the root value as 0. A JSON file over the size or depth limit is omitted, not shown as text. A file that does not parse as JSON is treated as text.
- `maxTextPatchBytes` limits the size of each file and, separately, the UTF-8 length of the finished patch.
- If two JSON files hold equal values but different text, the change is a text patch, limited by the size of the patch but not of the files. If their text is also equal, as when only a byte-order mark differs, the change has `pointer: ""` with the same `before` and `after`.
- Arrays are compared index by index only when both have at most 64 items. Otherwise the whole array is one change.
- One leading UTF-8 byte-order mark is dropped before a file is parsed or shown.
- An oversized file gets `omittedReason: "oversized"` and sets `truncated`. A binary file gets `omittedReason: "binary"` and does not. When both apply, `binary` wins.
- `maxChanges` also caps `decision.survivingRef.files`. Unavailable surviving files add `evidenceGaps` entries only when the decision's target is absent.

#### JSON that parsing would alter

A `.json` file is shown as text, in `changes` and in `decision.survivingRef.files`, when any of these holds anywhere in it:

- An object repeats a key, comparing keys after decoding escapes.
- A string or key contains an unpaired UTF-16 surrogate escape, such as `"\ud800"`.
- A number's nearest double has a magnitude above 2^53 − 1. This includes overflow, such as `1e999`.
- A number does not have the same decimal value as the shortest ECMAScript form of its nearest double, such as `1e-999` or `0.1000000000000000055`. `1.0`, `1e2`, and `-0` are unaffected.

The depth limit is checked first, so a file that is also nested too deeply is `oversized`. Results therefore never contain `null` in place of a number, and are always strict RFC 8259 JSON.

## Running the Reference Runner

```sh
# Node 24+
corepack pnpm test:conformance

# Bun 1.4+
bun scripts/run-conformance.mjs
```

Both runtimes execute all 83 vectors against `@bedstone/core`, `@bedstone/cli` (`--json`), and the pure terminal renderer, verifying exact cross-layer and cross-runtime parity.

The Rust verifier runs the same 83 vectors without using any TypeScript code:

```sh
cargo test --manifest-path reference/rust-verifier/Cargo.toml
```

`terminalMustContain` applies only to runners that render terminal output.
