//! Signed checkpoints and the pins clients keep (§15).

use std::collections::{BTreeMap, HashSet};

use serde_json::{Value, json};

use crate::error::{Code, Error, Result, ensure, err, valid};
use crate::fields::{Fields, is_digest, is_fingerprint, is_ref_name, is_repo_id, units};
use crate::json::MAX_SAFE_INTEGER;
use crate::manifest::{
    Signature, Signer, VERSION, check_size, decode_canonical, read_signers, signed_digest,
};
use crate::policy::CHECKPOINT;
use crate::state::{Fingerprint, MAX_REFS, State};
use crate::verify::Signing;

/// A checkpoint that is valid in itself.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub digest: String,
    pub repo_id: String,
    pub version: u64,
    pub prev: Option<String>,
    pub signed_at: u64,
    pub policy_ref: String,
    pub refs: BTreeMap<String, String>,
    /// The six claimed values, under the claimed `repoId`.
    pub fingerprint: Fingerprint,
    pub has_timestamp_proof: bool,
    pub signers: Vec<Signer>,
    pub signatures: Vec<Signature>,
    pub raw: Value,
}

fn read_refs(fields: &mut Fields<'_>) -> Result<BTreeMap<String, String>> {
    fields
        .opt_map("refs", MAX_REFS, is_ref_name)?
        .into_iter()
        .flatten()
        .map(
            |(name, head)| match head.as_str().filter(|h| is_digest(h)) {
                Some(head) => Ok((name.clone(), head.to_owned())),
                None => err(Code::InvalidManifest, "a ref head is not a digest"),
            },
        )
        .collect()
}

impl Checkpoint {
    pub fn decode(text: &str) -> Result<Self> {
        Self::parse(decode_canonical(text)?)
    }

    pub fn parse(raw: Value) -> Result<Self> {
        check_size(&raw)?;
        let mut fields = Fields::new(&raw, "checkpoint")?;
        fields.literal("version", VERSION)?;
        fields.literal("type", CHECKPOINT)?;
        let repo_id = fields.text("repoId", is_repo_id)?;
        let version = fields.integer("checkpointVersion", 1, MAX_SAFE_INTEGER)?;
        let prev = fields.opt_text("prevCheckpointDigest", is_digest)?;
        valid(
            prev.is_some() == (version > 1),
            "prevCheckpointDigest is present exactly when checkpointVersion exceeds 1",
        )?;
        let signed_at = fields.timestamp("signedAt")?;
        let policy_ref = fields.text("policyRef", is_digest)?;
        fields.need("refs")?;
        let refs = read_refs(&mut fields)?;
        let fingerprint = {
            let mut fields = Fields::new(fields.need("fingerprint")?, "fingerprint")?;
            let fingerprint = Fingerprint {
                repo_id: repo_id.clone(),
                state_fingerprint: fields.text("stateFingerprint", is_fingerprint)?,
                durable_count: fields.integer("durableCount", 0, MAX_SAFE_INTEGER)?,
                durable_order_digest: fields.text("durableOrderDigest", is_fingerprint)?,
                governance_digest: fields.text("governanceDigest", is_fingerprint)?,
                records_digest: fields.text("recordsDigest", is_fingerprint)?,
                refs_digest: fields.text("refsDigest", is_fingerprint)?,
            };
            fields.finish()?;
            fingerprint
        };
        let proof = fields.get("timestampProof");
        if let Some(proof) = proof {
            let mut fields = Fields::new(proof, "timestampProof")?;
            fields.text("authority", |text| units(text) > 0)?;
            fields.text("token", |text| units(text) > 0)?;
            fields.finish()?;
        }
        let (signers, signatures) = read_signers(&mut fields)?;
        fields.finish()?;
        valid(
            signers.iter().all(|signer| signer.delegation.is_none()),
            "a checkpoint signer cannot be delegated",
        )?;
        Ok(Self {
            digest: signed_digest(&raw),
            repo_id,
            version,
            prev,
            signed_at,
            policy_ref,
            refs,
            fingerprint,
            has_timestamp_proof: proof.is_some(),
            signers,
            signatures,
            raw,
        })
    }
}

/// What a client remembers about the last checkpoint it verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub repo_id: String,
    pub checkpoint_version: u64,
    pub checkpoint_digest: String,
    pub active_policy_digest: String,
    pub refs: BTreeMap<String, String>,
    pub durable_count: u64,
    pub durable_order_digest: String,
    pub state_fingerprint: String,
}

impl Pin {
    pub fn parse(value: &Value) -> Result<Self> {
        let mut fields = Fields::new(value, "pinnedCheckpoint")?;
        fields.need("refs")?;
        let pin = Self {
            repo_id: fields.text("repoId", is_repo_id)?,
            checkpoint_version: fields.integer("checkpointVersion", 1, MAX_SAFE_INTEGER)?,
            checkpoint_digest: fields.text("checkpointDigest", is_digest)?,
            active_policy_digest: fields.text("activePolicyDigest", is_digest)?,
            refs: read_refs(&mut fields)?,
            durable_count: fields.integer("durableCount", 0, MAX_SAFE_INTEGER)?,
            durable_order_digest: fields.text("durableOrderDigest", is_fingerprint)?,
            state_fingerprint: fields.text("stateFingerprint", is_fingerprint)?,
        };
        fields.finish()?;
        Ok(pin)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "repoId": self.repo_id,
            "checkpointVersion": self.checkpoint_version,
            "checkpointDigest": self.checkpoint_digest,
            "activePolicyDigest": self.active_policy_digest,
            "refs": self.refs,
            "durableCount": self.durable_count,
            "durableOrderDigest": self.durable_order_digest,
            "stateFingerprint": self.state_fingerprint,
        })
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedCheckpoint {
    pub digest: String,
    pub version: u64,
    pub verified_signers: Vec<String>,
    pub next_pin: Pin,
}

impl VerifiedCheckpoint {
    /// The result of `verifyCheckpoint`.
    pub fn to_json(&self) -> Value {
        json!({
            "checkpointDigest": self.digest,
            "checkpointVersion": self.version,
            "verifiedSigners": self.verified_signers,
            "nextPin": self.next_pin.to_json(),
        })
    }
}

/// Decides whether a `timestampProof`, or its absence, is acceptable.
pub type TimestampHook<'a> = &'a dyn Fn(Option<&Value>) -> bool;

#[derive(Clone, Copy, Default)]
pub struct CheckpointOptions<'a> {
    pub pin: Option<&'a Pin>,
    /// Checkpoints that link a pin to the verified one across a version gap.
    pub intermediates: &'a [Value],
    /// Accepts a `timestampProof`. Supplying the hook makes the proof required.
    pub timestamp_hook: Option<TimestampHook<'a>>,
}

/// `verifyCheckpoint` (§15.2). `state` is the state at the position the checkpoint describes.
pub fn verify_checkpoint(
    state: &State,
    checkpoint: &Checkpoint,
    options: CheckpointOptions<'_>,
) -> Result<VerifiedCheckpoint> {
    let bind = |condition, message| ensure(condition, Code::BindingMismatch, message);
    bind(
        checkpoint.repo_id == state.repo_id(),
        "the checkpoint is for another repository",
    )?;
    let policy = state.active_policy();
    let rule = policy
        .checkpoint_policy
        .as_ref()
        .filter(|_| checkpoint.policy_ref == state.active_policy_digest());
    let Some(rule) = rule else {
        return err(
            Code::BindingMismatch,
            "policyRef is not an active policy with a checkpointPolicy",
        );
    };
    let heads = || {
        let refs = state.refs().iter();
        refs.filter_map(|(name, r)| Some((name.clone(), r.head.clone()?)))
    };
    let heads: BTreeMap<String, String> = heads().collect();
    bind(checkpoint.refs == heads, "refs are not the verified heads")?;
    let fingerprint = state.fingerprint();
    ensure(
        checkpoint.fingerprint == fingerprint,
        Code::DigestMismatch,
        "the fingerprint is not that of the verified state",
    )?;
    bind(
        checkpoint.signed_at >= state.logged(state.active_policy_digest()).signed_at(),
        "the checkpoint is signed before the active policy",
    )?;

    let signing = Signing {
        state,
        policy,
        rp: &state.relying_party().under(policy),
        kind: CHECKPOINT,
        digest: &checkpoint.digest,
        signed_at: checkpoint.signed_at,
        now: None,
        checkpoint_keys: Some(&rule.key_ids),
    };
    let signed = || checkpoint.signers.iter().zip(&checkpoint.signatures);
    let keys = signed()
        .map(|(signer, signature)| signing.policy_key(signer, signature))
        .collect::<Result<Vec<_>>>()?;
    for (entry, (_, signature)) in keys.iter().zip(signed()) {
        signing.verify(&entry.key, signature)?;
    }
    let achieved = checkpoint.signers.len() as u64;
    if achieved < rule.k {
        return Err(Error::new(Code::QuorumNotMet, "too few checkpoint signers")
            .with("reason", "insufficient_signatures")
            .with("required", rule.k)
            .with("achieved", achieved));
    }
    if let Some(pin) = options.pin {
        check_pin(state, checkpoint, pin, options.intermediates)?;
    }
    if let Some(accepts) = options.timestamp_hook {
        ensure(
            accepts(checkpoint.raw.get("timestampProof")),
            Code::BindingMismatch,
            "the timestamp proof was not accepted",
        )?;
    }
    Ok(VerifiedCheckpoint {
        digest: checkpoint.digest.clone(),
        version: checkpoint.version,
        verified_signers: checkpoint
            .signers
            .iter()
            .map(|s| s.key_id.clone())
            .collect(),
        next_pin: Pin {
            repo_id: checkpoint.repo_id.clone(),
            checkpoint_version: checkpoint.version,
            checkpoint_digest: checkpoint.digest.clone(),
            active_policy_digest: state.active_policy_digest().to_owned(),
            refs: heads,
            durable_count: fingerprint.durable_count,
            durable_order_digest: fingerprint.durable_order_digest,
            state_fingerprint: fingerprint.state_fingerprint,
        },
    })
}

/// Step 9 of §15.2.
fn check_pin(
    state: &State,
    checkpoint: &Checkpoint,
    pin: &Pin,
    intermediates: &[Value],
) -> Result<()> {
    let bind = |condition, message| ensure(condition, Code::BindingMismatch, message);
    let extends = |condition, message| ensure(condition, Code::HeadMismatch, message);
    bind(
        pin.repo_id == state.repo_id(),
        "the pin is for another repository",
    )?;
    extends(
        checkpoint.version >= pin.checkpoint_version,
        "the checkpoint is older than the pin",
    )?;
    if checkpoint.version == pin.checkpoint_version {
        bind(
            checkpoint.digest == pin.checkpoint_digest,
            "another checkpoint has the pinned version",
        )?;
    } else {
        let between = pin.checkpoint_version + 1..checkpoint.version;
        let claimed = |value: &Value| value.get("checkpointVersion").and_then(Value::as_u64);
        let mut chain: Vec<&Value> = intermediates
            .iter()
            .filter(|value| claimed(value).is_some_and(|v| between.contains(&v)))
            .collect();
        chain.sort_by_key(|value| claimed(value));
        let versions: HashSet<_> = chain.iter().map(|value| claimed(value)).collect();
        ensure(
            versions.len() == chain.len() && chain.len() as u64 == between.end - between.start,
            Code::CheckpointRequired,
            "the version chain to the pin is not complete",
        )?;
        let mut links = Vec::new();
        for value in chain {
            let link = Checkpoint::parse(value.clone())?;
            bind(
                link.repo_id == state.repo_id(),
                "an intermediate checkpoint is for another repository",
            )?;
            links.push(link);
        }
        let mut below = &pin.checkpoint_digest;
        for link in links.iter().chain([checkpoint]) {
            bind(
                link.prev.as_ref() == Some(below),
                "the version chain does not link back to the pin",
            )?;
            below = &link.digest;
        }
    }
    extends(
        reaches(
            state.active_policy_digest(),
            &pin.active_policy_digest,
            |digest| state.get(digest)?.manifest.policy_ref.as_deref(),
        ),
        "the active policy does not descend from the pinned one",
    )?;
    for (name, pinned) in &pin.refs {
        let reached = state.head(name).is_some_and(|head| {
            reaches(head, pinned, |digest| {
                Some(state.get(digest)?.manifest.parents().first()?.as_str())
            })
        });
        extends(reached, "a ref does not descend from its pinned head")?;
    }
    let Some(run) = state.durable_run(pin.durable_count) else {
        return err(
            Code::HeadMismatch,
            "the state holds fewer durable artifacts",
        );
    };
    ensure(
        run == pin.durable_order_digest,
        Code::DigestMismatch,
        "the durable order does not extend the pinned one",
    )
}

/// Whether following `next` from `from` arrives at `to`.
fn reaches<'a>(from: &'a str, to: &str, next: impl Fn(&str) -> Option<&'a str>) -> bool {
    let mut at = Some(from);
    while let Some(digest) = at {
        if digest == to {
            return true;
        }
        at = next(digest);
    }
    false
}
