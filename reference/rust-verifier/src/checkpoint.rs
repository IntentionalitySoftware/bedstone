//! GC-safe signed checkpoints and extension-proof client pins.

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::digest::{json_digest, unsigned_digest};
use crate::error::{Code, Result, ensure, err};
use crate::manifest::{Checkpoint, Kind, Pin};
use crate::signature;
use crate::state::{Mode, State, check_signer_active};

#[derive(Clone, Debug)]
pub struct VerifiedCheckpoint {
    pub digest: String,
    pub version: u64,
    pub verified_signers: Vec<String>,
    pub next_pin: Pin,
}

impl Pin {
    pub fn to_json(&self) -> Value {
        json!({
            "bedstoneId": self.bedstone_id,
            "checkpointVersion": self.checkpoint_version,
            "checkpointDigest": self.checkpoint_digest,
            "activePolicyDigest": self.active_policy_digest,
            "refs": self.refs,
            "permanentNonBranchCount": self.permanent_non_branch_count,
            "permanentNonBranchDigest": self.permanent_non_branch_digest,
        })
    }
}

/// Digests of permanent non-branch artifacts in log order.
fn permanent_log(state: &State) -> Vec<&str> {
    state
        .entries()
        .iter()
        .filter(|e| e.manifest.kind.is_permanent_non_branch())
        .map(|e| e.digest.as_str())
        .collect()
}

/// Verifies `value` as the checkpoint of `state`, optionally proving it extends `pin`.
pub fn verify_checkpoint(
    state: &State,
    value: &Value,
    pin: Option<&Pin>,
    mode: Mode,
) -> Result<VerifiedCheckpoint> {
    let checkpoint = Checkpoint::parse(value)?;
    let digest = unsigned_digest(value, "signatures");
    let Some(policy) = &state.active_policy().checkpoint_policy else {
        return err(
            Code::InsufficientRole,
            "active policy authorizes no checkpoint signers",
        );
    };
    let binding = |ok, message: &str| ensure(ok, Code::BindingMismatch, message);
    binding(
        checkpoint.bedstone_id == state.bedstone_id,
        "checkpoint names another repository",
    )?;
    binding(
        checkpoint.active_policy_digest == state.active_policy_digest
            && checkpoint.policy_ref == state.active_policy_digest,
        "checkpoint does not bind the active policy",
    )?;
    binding(
        checkpoint.refs == state.refs,
        "checkpoint refs differ from verified refs",
    )?;

    let log = permanent_log(state);
    let log_digest = json_digest(&json!(log));
    ensure(
        checkpoint.permanent_non_branch_count == log.len() as u64
            && checkpoint.permanent_non_branch_digest == log_digest,
        Code::DigestMismatch,
        "checkpoint does not commit to the ordered permanent log",
    )?;

    let mut signers = Vec::new();
    let mut keys = HashSet::new();
    for signature in &checkpoint.signatures {
        let id = &signature.signer_id;
        let Some(signer) = state
            .active_policy()
            .signers
            .get(id)
            .filter(|_| policy.signer_ids.contains(id))
        else {
            return err(
                Code::InsufficientRole,
                format!("{id} is not a checkpoint signer"),
            );
        };
        ensure(
            signer.algorithm == signature.algorithm,
            Code::BindingMismatch,
            "signature algorithm mismatch",
        )?;
        check_signer_active(signer, checkpoint.signed_at, mode)?;
        let key = signer.key()?;
        let device_bound_only = state.active_policy().device_bound_only;
        signature::verify(
            &key,
            signature,
            &digest,
            &state.relying_party,
            device_bound_only,
        )?;
        if !signers.contains(id) && keys.insert(key.fingerprint()) {
            signers.push(id.clone());
        }
    }
    ensure(
        signers.len() as u64 >= policy.k.unwrap_or(1),
        Code::QuorumNotMet,
        "too few checkpoint signers",
    )?;

    if let Some(pin) = pin {
        check_pin(&checkpoint, &digest, pin)?;
        verify_state_extends_pin(state, pin)?;
    }
    Ok(VerifiedCheckpoint {
        version: checkpoint.checkpoint_version,
        verified_signers: signers,
        next_pin: Pin {
            bedstone_id: checkpoint.bedstone_id,
            checkpoint_version: checkpoint.checkpoint_version,
            checkpoint_digest: digest.clone(),
            active_policy_digest: checkpoint.active_policy_digest,
            refs: checkpoint.refs,
            permanent_non_branch_count: checkpoint.permanent_non_branch_count,
            permanent_non_branch_digest: checkpoint.permanent_non_branch_digest,
        },
        digest,
    })
}

fn check_pin(checkpoint: &Checkpoint, digest: &str, pin: &Pin) -> Result<()> {
    let version = checkpoint.checkpoint_version;
    ensure(
        checkpoint.bedstone_id == pin.bedstone_id,
        Code::BindingMismatch,
        "pin names another repository",
    )?;
    ensure(
        version >= pin.checkpoint_version,
        Code::HeadMismatch,
        "checkpoint version rolled back behind the pin",
    )?;
    ensure(
        version != pin.checkpoint_version || digest == pin.checkpoint_digest,
        Code::BindingMismatch,
        "a different checkpoint was signed at the pinned version",
    )?;
    ensure(
        version != pin.checkpoint_version + 1
            || checkpoint.prev_checkpoint_digest.as_deref() == Some(&pin.checkpoint_digest),
        Code::BindingMismatch,
        "consecutive checkpoint does not chain to the pin",
    )
}

/// Proves `state` extends everything `pin` committed to.
pub fn verify_state_extends_pin(state: &State, pin: &Pin) -> Result<()> {
    ensure(
        state.bedstone_id == pin.bedstone_id,
        Code::BindingMismatch,
        "pin names another repository",
    )?;
    ensure(
        descends(
            state,
            &state.active_policy_digest,
            &pin.active_policy_digest,
        ),
        Code::HeadMismatch,
        "active policy does not descend from the pinned policy",
    )?;
    for (name, pinned) in &pin.refs {
        ensure(
            state
                .refs
                .get(name)
                .is_some_and(|head| descends(state, head, pinned)),
            Code::HeadMismatch,
            format!("ref {name} does not descend from its pinned head"),
        )?;
    }
    let log = permanent_log(state);
    let count = usize::try_from(pin.permanent_non_branch_count).unwrap_or(usize::MAX);
    let Some(prefix) = log.get(..count) else {
        return err(
            Code::HeadMismatch,
            "permanent log is shorter than the pinned log",
        );
    };
    ensure(
        json_digest(&json!(prefix)) == pin.permanent_non_branch_digest,
        Code::DigestMismatch,
        "permanent log does not extend the pinned prefix",
    )
}

/// Whether `head` equals `ancestor` or reaches it through branch parents.
fn descends(state: &State, head: &str, ancestor: &str) -> bool {
    let mut seen = HashSet::new();
    let mut pending = vec![head];
    while let Some(digest) = pending.pop() {
        if digest == ancestor {
            return true;
        }
        if let Some(entry) = state.get(digest).filter(|e| e.manifest.kind != Kind::Stage)
            && seen.insert(digest)
        {
            pending.extend(entry.manifest.parents.iter().map(String::as_str));
        }
    }
    false
}
