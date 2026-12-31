# Security & Threat Model

Bedstone is designed around a single core invariant: **validity lives in the signed artifact DAG, not the host.** Every artifact is canonicalized with RFC 8785 (JCS), content-addressed by SHA-256, and verified against the governing policy starting from the signed `inception` root of trust (`bedstone:<sha256>`).

## What Bedstone Protects Against

1. **Rogue agents or delegated keys self-promoting or escalating privileges**
   - Ephemeral keys scoped to `stage` or authorized via 1-hop `delegated-ed25519` certificates cannot advance committed refs (`InsufficientRole`).
   - Delegation is strictly 1-hop (nested delegation is rejected), strictly limited to `stage`, `ticket_delta`, `note`, and `alert`, cannot impersonate an existing registered signer ID (`BindingMismatch`) or widen its issuer's `[notBefore, notAfter]` validity window (`KeyExpired`), and is monotonically attenuated against the issuer's `DelegationAuthority` (TTL, kinds, path prefixes, target refs, optional `allowedBaseCommits`, and optional `maxStageTtlMs`). Delegated `alert` artifacts cannot resolve alerts authored by other signers.
   - A `policy` artifact cannot authorize itself using a key it adds, unrevokes, or elevates into `policyQuorum`, `emergencyRevocation`, `approvalGateExecutorRoles`, or `checkpointPolicy` (`SelfAuthorization`, V2).
2. **Leaked or over-scoped host credentials & Worker RBAC bugs**
   - Even if an application route has an authorization bug or a storage/API token leaks, unauthorized mutations fail cryptographic verification (V0–V6) on write and during offline verification.
3. **Cross-repository, cross-ref, and wrong-parent replay**
   - Signatures bind `bedstone_id`, `kind`, `ref`, `parents`, and payload/tree digests (`BindingMismatch`, V3).
4. **Weak or non-verified human assertions & scoped approval bypass**
   - WebAuthn assertions (`webauthn-es256`) require `UP = 1` and `UV = 1` (biometric/PIN user verification; otherwise `UserVerificationRequired`) and enforce `BE = 0` when policy or a gate sets `deviceBoundOnly: true` (`DeviceBoundKeyRequired`, V5).
   - When `policy.approvalGates` apply to a target ref, direct `commit` bypass is blocked, promotions must be fast-forward, repo-wide `policy.deviceBoundOnly: true` acts as a strict floor across all gates, every applicable gate must reach its distinct-key quorum under log-sequence (`seq`) latest-decision-wins semantics (immune to promote backdating and clock skew), and `distinctFromAuthor` excludes both the stage delegate and its delegating issuer. On ungated refs, approval-backed `promotionQuorum` counts only unscoped approvals whose signers also satisfy `pathRules`, and an active unscoped rejection by a signer with both a promotion role and an approval role blocks promotion until `promotionQuorum.k` such signers approve.
   - A stage can be promoted once, and only by a `promote` signed before `stage.signed_at + stage.ttl_ms`. Both rules hold offline and live, so a stale or already used approval trail cannot land a stage again (`BindingMismatch`).
5. **Expired, revoked, or colluding signers**
   - Policy updates form a **single repository-wide active policy lineage**: every `policy` artifact must descend from `activePolicyDigest` (preventing revoked keys from forking a pre-revocation parent onto another ref), and every protected-ref write (`policy`, `commit`, `promote` on `main`/`policy` or `protectedRefs`) is authorized against the repository-wide active policy.
   - Keys are checked against `[notBefore, notAfter]` and revocation state in the governing policy (`KeyExpired`, `KeyRevoked`, V4) without invalidating historical artifacts signed prior to revocation, and must use canonical key encodings (JWK, raw, or canonical DER SPKI; small-order Ed25519 torsion points and non-canonical SPKI encodings are rejected with `InvalidManifest`).
   - Low-ceremony `emergencyRevocation` permits strictly monotonic signer revocation while enforcing anti-lockout guards: it cannot revoke `policyQuorum`/`promotionQuorum` role holders, nor reduce active eligible signers below `gate.k` for any `approvalGate` or below `checkpointPolicy.k` for `checkpointPolicy`.
   - Quorums require `k` distinct signer IDs and distinct canonical key fingerprints (`QuorumNotMet`, V6). When `promotionQuorum.k > 1`, direct `commit` artifacts on protected refs also require `k` distinct authorized signers. To disable direct commits on `main` entirely and enforce stage-only promotion (especially with `distinctFromAuthor: true`), configure `commitRolesByRef: { main: [] }`.
   - Under `distinctFromAuthor: true`, multi-parent merge `promote` artifacts may only include file entries whose `(sha256, size, mode)` appear verbatim at that path in the promoted `stage.tree` or one of the merge `parents`' trees; introducing unreviewed promoter-authored entries is rejected with `BindingMismatch`.
6. **Silent storage tampering & projection corruption**
   - Tampering with artifact JSON key order/whitespace or blob bytes fails digest verification (`DigestMismatch`).
   - Corrupted derived views/tables fail deterministic replay verification (`CorruptProjection`, V7).
7. **Bundle rollback, equivocation, reordering & retroactive omission of non-branch artifacts**
   - When `policy.checkpointPolicy` is configured, each permanent write atomically advances a strictly monotonic `SignedCheckpoint` (`checkpoint_version` 1, 2, 3, ..., chained via `prev_checkpoint_digest`) binding `active_policy_digest`, exact committed `refs`, and the **log-ordered** `permanent_non_branch_digest` / `permanent_non_branch_count` over all `ticket_delta`, `note`, `alert`, and `approval` artifacts.
   - GC-able unpromoted `stage` artifacts are deliberately excluded from `permanent_non_branch_digest`, and `gcStages()` never decrements `checkpoint_version`, so garbage collection of expired, superseded, or rejected stages never alters the ordered permanent prefix or invalidates verified checkpoints.
   - Local client pins (`PinnedCheckpoint`) record `activePolicyDigest`, committed `refs`, `permanentNonBranchCount`, and `permanentNonBranchDigest`. Consumers verifying bundles offline (`verifyCheckpoint` / `verifyStateExtendsPin` / `bedstone verify --pin-file <path>`) cryptographically prove state extension—rejecting version rollback, active-policy rollback (even by a current or revoked/rotated checkpoint key), ref deletion/rollback, permanent log truncation (`HeadMismatch`), same-version equivocation, broken consecutive `prev_checkpoint_digest` chains (`BindingMismatch`), and any omission, substitution, or reordering of permanent non-branch artifacts (`DigestMismatch`).
   - `alert` artifacts with `resolves_alert` must reference an existing prior alert (`BindingMismatch`), and individual ticket threads can additionally bind causal history with optional `prev_ticket_delta` chaining so mid-thread deletion fails offline verification (`BindingMismatch`) and live-mode forks fail CAS (`HeadMismatch`).

## Explicit Threat-Model Boundaries (What Bedstone Does NOT Eliminate)

- **Compromised web UI / "what you see is not what you sign" (WYSIWYS):**
  A compromised web server or browser frontend can display one diff to a human reviewer while sending a different `artifact_digest` challenge to `navigator.credentials.get()`. Because the authenticator signs the challenge it receives without independently rendering the repository diff, server-side WebAuthn verification alone cannot detect that the human was shown a misleading UI.
- **How to close this gap:**
  High-authority promotions and policy updates should be inspected and signed through an **independent local client** (`@bedstone/cli` or a local offline verifier) that fetches the bundle/artifacts, verifies the DAG from `inception`, computes the local diff and `artifact_digest` independently, and signs only the locally verified digest.
- **Checkpoint trust boundary (extension-proof pins vs. external witnesses):**
  - **What extension-proof pins close:** Once a consumer pins checkpoint version `N`, even a compromised holder of a current or revoked/rotated checkpoint key cannot roll back `activePolicyDigest` or any committed ref, truncate the permanent log, or omit, substitute, or reorder any `ticket_delta`, `note`, `alert`, or `approval` covered by `vN`; `verifyStateExtendsPin` rejects any non-extending history regardless of checkpoint version jumps.
  - **What host-signed checkpoints still do NOT close:** If `checkpointPolicy.signerIds` contains only a host-held key and the host itself is compromised, that host can still censor or drop a brand-new write *before* emitting a checkpoint (or before any consumer observes and pins it), or serve diverging split views to two uncoordinated consumers who never compare pins.
  - **How to close this gap:** Point `policy.checkpointPolicy.signerIds` at an independent external witness (or `k`-of-`n` witness quorum, which verifies extension via `verifyStateExtendsPin` before co-signing), and optionally enforce a `timestamp_proof` via `requireTimestampProof: true` and the injected `verifyTimestampProof` hook.

## Additional Operational Boundaries

- Bedstone is **auth-agnostic**: it verifies cryptographic keys and WebAuthn assertions, not user accounts, login sessions, or IdP integrations.
- Bedstone does not protect against a compromised promoter private key or stolen unlocked authenticator device; use `k`-of-`n` quorums, `distinctFromAuthor: true`, scoped `approvalGates`, `commitRolesByRef: { main: [] }`, short-lived `notAfter` windows, `emergencyRevocation`, and `deviceBoundOnly: true` to limit blast radius.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the maintainers at **security@bedstone.dev** with reproduction steps, affected package versions, and impact assessment.
