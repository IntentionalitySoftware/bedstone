# Security & Threat Model

Bedstone is designed around a single core invariant: **validity lives in the signed artifact DAG, not the host.** Every artifact is canonicalized with RFC 8785 (JCS), content-addressed by SHA-256, and verified against the policy active at its first parent starting from the signed `inception` root of trust (`bedstone:<sha256>`).

## What Bedstone Protects Against

1. **Rogue agents self-promoting or escalating privileges**
   - Ephemeral agent keys scoped to `stage` cannot advance committed refs (`InsufficientRole`).
   - A `policy` artifact cannot authorize itself using a key it adds or elevates (`SelfAuthorization`, V2).
2. **Leaked or over-scoped host credentials & Worker RBAC bugs**
   - Even if an application route has an authorization bug or a storage/API token leaks, unauthorized mutations fail cryptographic verification (V0–V6) on write and during offline verification.
3. **Cross-repository, cross-ref, and wrong-parent replay**
   - Signatures bind `bedstone_id`, `kind`, `ref`, `parents`, and payload/tree digests (`BindingMismatch`, V3).
4. **Weak or non-verified human assertions**
   - WebAuthn promoter assertions (`webauthn-es256`) require `UP = 1` and `UV = 1` (biometric/PIN user verification; otherwise `UserVerificationRequired`) and enforce `BE = 0` when policy sets `deviceBoundOnly: true` (`DeviceBoundKeyRequired`, V5).
5. **Expired, revoked, or colluding signers**
   - Policy updates form a **single repository-wide active policy lineage**: every `policy` artifact must descend from `activePolicyDigest` (preventing revoked keys from forking a pre-revocation parent onto another ref), and every protected-ref write (`policy`, `commit`, `promote` on `main`/`policy` or `protectedRefs`) is authorized against the repository-wide active policy.
   - Keys are checked against `[notBefore, notAfter]` and revocation state in the governing policy (`KeyExpired`, `KeyRevoked`, V4) without invalidating historical artifacts signed prior to revocation, and must use canonical key encodings (JWK, raw, or canonical DER SPKI; non-canonical SPKI encodings are rejected with `InvalidManifest`).
   - Quorums require `k` distinct signer IDs and distinct canonical key fingerprints (`QuorumNotMet`, V6). When `promotionQuorum.k > 1`, direct `commit` artifacts on protected refs also require `k` distinct authorized signers. To disable direct commits on `main` entirely and enforce stage-only promotion (especially with `distinctFromAuthor: true`), configure `commitRolesByRef: { main: [] }`.
   - Under `distinctFromAuthor: true`, multi-parent merge `promote` artifacts may only include file entries whose `(sha256, size, mode)` appear verbatim at that path in the promoted `stage.tree` or one of the merge `parents`' trees; introducing unreviewed promoter-authored entries is rejected with `BindingMismatch`.
6. **Silent storage tampering & projection corruption**
   - Tampering with artifact JSON key order/whitespace or blob bytes fails digest verification (`DigestMismatch`).
   - Corrupted derived views/tables fail deterministic replay verification (`CorruptProjection`, V7).

## Explicit Threat-Model Boundaries (What Bedstone Does NOT Eliminate)

- **Compromised web UI / "what you see is not what you sign" (WYSIWYS):**
  A compromised web server or browser frontend can display one diff to a human reviewer while sending a different `artifact_digest` challenge to `navigator.credentials.get()`. Because the authenticator signs the challenge it receives without independently rendering the repository diff, server-side WebAuthn verification alone cannot detect that the human was shown a misleading UI.
- **How to close this gap:**
  High-authority promotions and policy updates should be inspected and signed through an **independent local client** (`@bedstone/cli` or a local offline verifier) that fetches the bundle/artifacts, verifies the DAG from `inception`, computes the local diff and `artifact_digest` independently, and signs only the locally verified digest.

## Additional Operational Boundaries

- **Non-branch artifact omission & reordering in standalone offline bundles (v0):**
  Committed branch artifacts (`policy`, `commit`, `promote`) form a hash-chained DAG enforced by compare-and-swap (CAS) on ref heads and a single active policy lineage. By contrast, standalone non-branch artifacts (`ticket_delta`, `note`, `alert`, `approval`, and unpromoted `stage`) pin a `policy_ref` and `parents` but are not mutually chained in v0. Inside `BedstoneDO`, `verifyAndRebuild()` tracks a monotonic `expected_artifact_count` (decremented only by legitimate `gcStages()` sweeps) and fails closed with `CorruptProjection` if authoritative rows are deleted from SQLite. However, a malicious host exporting a standalone offline bundle can still omit or reorder unchained non-branch artifacts (or truncate the tail of the log) without breaking offline signature verification of the remaining subset. Consumers requiring omission-evident offline archives should anchor exported bundle digests externally (or wait for v1 per-ticket chaining / checkpoint digests).
- Bedstone is **auth-agnostic**: it verifies cryptographic keys and WebAuthn assertions, not user accounts, login sessions, or IdP integrations.
- Bedstone does not protect against a compromised promoter private key or stolen unlocked authenticator device; use `k`-of-`n` quorums, `distinctFromAuthor: true`, `commitRolesByRef: { main: [] }`, short-lived agent `notAfter` windows, and `deviceBoundOnly: true` to limit blast radius.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the maintainers at **security@bedstone.dev** with reproduction steps, affected package versions, and impact assessment.
