# Security

Bedstone rests on one invariant: **validity lives in the signed log, not in the host.** Every artifact has one canonical form (RFC 8785), is named by its SHA-256 digest, and is verified against the policy in force at its position, starting from the signed `inception` artifact. The repository ID is the digest of that artifact.

This document describes v0.3. [`specs/v0.3.md`](specs/v0.3.md) has the exact rules.

## What Bedstone protects against

1. **A key that goes beyond its role**
   - A key that may only stage cannot move a ref. Landing a stage takes a `promote` artifact from keys that meet the quorum or the approval gates.
   - A `policy` artifact is verified under the policy it replaces, so it cannot authorize itself.
   - A delegation covers only `stage` and `record`, ends at a fixed time, and cannot be passed on. It can be bounded to refs, paths, digests, and topics, and never grants more than its issuer may do at the moment of use.
2. **A compromised host, a stolen access token, or a bug in an application's own access control**
   - None of these can produce a signature. An artifact that nobody authorized fails verification on the host and for everyone who verifies the log offline.
3. **Replay and substitution**
   - Each signature covers the repository, the kind, the policy in force, the parents, the content, and the list of signers with the delegation they act under. An artifact cannot be moved to another repository or ref, or attributed to another signer.
   - A stage can be promoted once, and not after it expires.
4. **Weak approval**
   - An approval targets one exact stage. A gate can require several distinct keys, a passkey with user verification, a device-bound passkey, and approvers other than the author. For a delegated stage, both the delegate and the issuer count as its author.
   - A ref with a gate takes no direct commits, and the promoter cannot change what was approved.
   - For each key only the latest decision counts, by signed time and then by digest. Every implementation therefore evaluates a gate in the same way.
5. **Stolen keys**
   - A `revocation` applies from its position in the log on, so backdating an artifact does not help a thief. It binds the key material and not its name, is permanent, and ends every delegation the key issued.
   - A stage signed by a revoked key can no longer be promoted, and neither can a stage that integrates it.
   - An emergency quorum can revoke operational keys quickly, and cannot remove the keys that govern the repository. A revocation that would make a quorum or a gate impossible to meet is refused.
6. **Quantum computers and weak algorithms**
   - New keys are ML-DSA-65 (FIPS 204) by default. A hardware key or a passkey can be paired with an ML-DSA-65 key, and then both signatures must verify.
   - A repository retires key types with `allowedKeyTypes` and `allowedKeyTypesByKind`. Validity never depends on a calendar date.
   - Malformed keys, points that are not on the curve, and small-order Ed25519 keys and signatures are rejected before or regardless of what the platform's library would accept.
   - A runtime that lacks an algorithm reports `UnsupportedAlgorithm`. It never reports the signature as valid or as invalid.
7. **Changed, missing, or reordered history**
   - Changed bytes fail their digest. A host can verify its log and rebuild everything derived from it.
   - A signed checkpoint covers the policy, every ref, and every durable artifact in order. A consumer that keeps a pin detects rollback, a removed or reordered artifact, and two different histories with the same checkpoint version.

## What Bedstone does not protect against

- **A bundle without outside evidence can be incomplete.** An exporter can leave out an artifact that nothing else refers to, such as a revocation, and the rest still verifies. Use `bedstone verify --require-checkpoint --pin-file <file>`, or compare with a fingerprint you already trust. Results report how far that evidence reaches in `attestedThroughSeq`.
- **A checkpoint signed only by the host does not defend against the host.** It can drop a new write before it signs, or show different histories to consumers who never compare their pins. Put at least one key that the host does not hold in the quorum of `checkpointPolicy`.
- **An old checkpoint is not a fresh one.** A pin bounds how old it can be. Nothing in a bundle proves that no newer history exists.
- **A misleading user interface.** A passkey signs the digest it is given, not what the screen shows. For important decisions, inspect and sign with a local client such as `@bedstone/cli`, which computes the change and the digest itself.
- **A stolen promoter key, until it is revoked.** Limit the damage with quorums, `distinctFromAuthor`, approval gates, validity windows, and an empty list in `commitRolesByRef` for refs that should take no direct commits.
- **Who a person is.** Bedstone verifies keys. Accounts, sessions, and the link between a person and a key are up to the application.
- **Confidentiality.** Artifacts and blobs are signed and not encrypted. Access tokens limit who can read from a host, and anyone with a bundle can read it.

## Notes for operators

- **Access tokens** limit who may use a host. They never stand in for a signature. Each is for one repository, and can be confined to scopes, refs, and paths. Every route except `GET /health` needs one.
- **Cloudflare Workers** need the `webcrypto_modern_algorithms` compatibility flag. Without it the host refuses ML-DSA-65 artifacts with `UnsupportedAlgorithm`.
- **A revocation or a policy update is never refused for a rate or a quota,** so that a flood cannot delay containment.
- **Erasure** (`POST /erase`) removes a repository from one host. It does not reach exported bundles, replicas, or the platform's own backups, which Cloudflare keeps for up to 30 days.
- **A verifier given to `setCryptoProvider`** decides whether signatures are valid. Use one you trust.

## Reporting a vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the maintainers at **security@bedstone.dev** with reproduction steps, affected package versions, and impact assessment.
