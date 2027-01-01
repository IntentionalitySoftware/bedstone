//! Repository state and how each artifact changes it (§6, §7.10, §13, §14).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::error::{Code, Result, err, valid};
use crate::jcs::{fingerprint, sha256_hex, utf16_cmp};
use crate::manifest::{
    Body, Content, Kind, LogEntry, Manifest, RefMode, Stage, Tree, VERSION, sorted_paths,
};
use crate::policy::{Key, KeyEntry, Policy};
use crate::webauthn::RelyingParty;

pub const MAX_REFS: usize = 1_024;

/// An artifact that has passed verification, with what verification established about it.
#[derive(Debug)]
pub struct Entry {
    pub seq: u64,
    pub manifest: Arc<Manifest>,
    /// The digest of the policy that governs the artifact, and that policy.
    pub policy_digest: String,
    pub policy: Arc<Policy>,
    /// For a stage, every stage reachable through `sourceStages`, in log order (§8.7).
    pub lineage: Vec<String>,
    /// For a record, the targets that were pins when it was logged (§11.3).
    pub pins: Vec<String>,
    /// The complete tree of a tree artifact or a tree-mode stage, however it is written (§12.3).
    pub tree: Option<Arc<Tree>>,
}

impl Entry {
    pub fn digest(&self) -> &str {
        &self.manifest.digest
    }

    pub fn kind(&self) -> Kind {
        self.manifest.kind
    }

    pub fn signed_at(&self) -> u64 {
        self.manifest.signed_at
    }

    /// Whether the artifact's first signature is device-bound (§3.6).
    pub fn is_device_bound(&self) -> bool {
        self.manifest.signatures[0].is_device_bound()
    }

    /// The digest of the delegation the artifact was signed through.
    pub fn delegation_digest(&self) -> Option<&str> {
        self.manifest.signers[0].delegation.as_deref()
    }

    /// The entry of signer `i` in the governing policy. Absent for a delegated signer.
    pub fn signer_key(&self, i: usize) -> Option<&KeyEntry> {
        let signer = &self.manifest.signers[i];
        if signer.delegation.is_some() {
            return None;
        }
        self.policy.keys.get(&signer.key_id)
    }

    pub fn as_stage(&self) -> &Stage {
        self.manifest.as_stage().expect("the entry is a stage")
    }

    /// Whether this is a content artifact in tree mode (§6.3).
    pub fn is_tree_artifact(&self) -> bool {
        self.kind() == Kind::Inception
            || (self.kind().is_content()
                && matches!(self.manifest.target(), Some((_, RefMode::Tree))))
    }
}

#[derive(Clone, Debug)]
pub struct RefState {
    pub mode: RefMode,
    pub head: Option<String>,
    pub log_length: u64,
}

#[derive(Clone, Debug)]
pub struct Lane {
    pub head: String,
    pub length: u64,
}

/// A running digest over a sequence of artifact digests (§14.1).
#[derive(Clone, Debug)]
struct RunningDigest(String);

impl RunningDigest {
    fn new(kind: &str, repo_id: &str) -> Self {
        Self(fingerprint(
            &json!({"type": kind, "version": VERSION, "repoId": repo_id}),
        ))
    }

    fn push(&mut self, digest: &str) {
        let bytes = format!("[\"{}\",\"{digest}\"]", self.0);
        self.0 = format!("sha256:{}", sha256_hex(bytes.as_bytes()));
    }
}

#[derive(Clone, Debug)]
struct Durability {
    /// The `seq` of the artifact whose application made each durable artifact durable.
    at: HashMap<String, u64>,
    order: Vec<String>,
    /// `durableOrderDigest` after each length of `order`, starting with the empty one.
    runs: Vec<String>,
    run: RunningDigest,
    governance: RunningDigest,
    records: RunningDigest,
    /// The ephemeral records that are not durable, in log order.
    waiting: Vec<Arc<Entry>>,
}

/// The six values of §14.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub repo_id: String,
    pub state_fingerprint: String,
    pub durable_count: u64,
    pub durable_order_digest: String,
    pub governance_digest: String,
    pub records_digest: String,
    pub refs_digest: String,
}

impl Fingerprint {
    /// The result of `computeStateFingerprint`.
    pub fn to_json(&self) -> Value {
        let mut out = self.members();
        out["version"] = VERSION.into();
        out["repoId"] = self.repo_id.as_str().into();
        out
    }

    /// The `fingerprint` member of a checkpoint (§15.1).
    pub fn members(&self) -> Value {
        json!({
            "stateFingerprint": self.state_fingerprint,
            "durableCount": self.durable_count,
            "durableOrderDigest": self.durable_order_digest,
            "governanceDigest": self.governance_digest,
            "recordsDigest": self.records_digest,
            "refsDigest": self.refs_digest,
        })
    }
}

/// The state of a log: a pure function of its artifacts.
#[derive(Clone, Debug, Default)]
pub struct State {
    repo_id: String,
    rp: RelyingParty,
    entries: Vec<Arc<Entry>>,
    index: HashMap<String, usize>,
    active_policy_digest: String,
    refs: BTreeMap<String, RefState>,
    promoted_by: HashMap<String, String>,
    integrated_by: HashMap<String, String>,
    lanes: HashMap<(String, String), Lane>,
    revoked_materials: HashSet<String>,
    revoked_delegations: HashSet<String>,
    /// The approvals of each target, in decision order.
    decisions: HashMap<String, Vec<Arc<Entry>>>,
    durability: Option<Durability>,
}

impl State {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn repo_id(&self) -> &str {
        &self.repo_id
    }

    pub fn relying_party(&self) -> &RelyingParty {
        &self.rp
    }

    /// Every artifact, in log order.
    pub fn entries(&self) -> &[Arc<Entry>] {
        &self.entries
    }

    pub fn get(&self, digest: &str) -> Option<&Arc<Entry>> {
        self.index.get(digest).map(|&i| &self.entries[i])
    }

    /// An artifact that verified state is known to hold.
    pub(crate) fn logged(&self, digest: &str) -> &Arc<Entry> {
        self.get(digest).expect("verified references resolve")
    }

    /// A read of `digest`, which fails with `NotFound` when the log does not hold it.
    pub fn find(&self, digest: &str) -> Result<&Arc<Entry>> {
        self.get(digest).map_or_else(
            || err(Code::NotFound, format!("{digest} is not in the log")),
            Ok,
        )
    }

    pub fn last_seq(&self) -> u64 {
        self.entries.last().map_or(0, |e| e.seq)
    }

    pub fn active_policy_digest(&self) -> &str {
        &self.active_policy_digest
    }

    pub fn active_policy(&self) -> &Arc<Policy> {
        self.policy(&self.active_policy_digest)
            .expect("a verified log has an active policy")
    }

    /// The policy carried by the `inception` or `policy` artifact `digest`.
    pub fn policy(&self, digest: &str) -> Option<&Arc<Policy>> {
        self.get(digest)?.manifest.carried_policy()
    }

    /// Every ref with an established mode, sorted by name.
    pub fn refs(&self) -> &BTreeMap<String, RefState> {
        &self.refs
    }

    pub fn head(&self, name: &str) -> Option<&str> {
        self.refs.get(name)?.head.as_deref()
    }

    /// The mode of a ref: what a policy declared or a first artifact established, else `tree`.
    pub fn mode_of(&self, name: &str) -> RefMode {
        self.refs.get(name).map_or(RefMode::Tree, |r| r.mode)
    }

    pub fn log_length(&self, name: &str) -> u64 {
        self.refs.get(name).map_or(0, |r| r.log_length)
    }

    pub fn promoted_by(&self, stage: &str) -> Option<&str> {
        self.promoted_by.get(stage).map(String::as_str)
    }

    pub fn integrated_by(&self, stage: &str) -> Option<&str> {
        self.integrated_by.get(stage).map(String::as_str)
    }

    pub fn lane(&self, topic: &str, series: &str) -> Option<&Lane> {
        self.lanes.get(&(topic.to_owned(), series.to_owned()))
    }

    pub fn is_material_revoked(&self, material: &str) -> bool {
        self.revoked_materials.contains(material)
    }

    pub fn is_key_revoked(&self, key: &Key) -> bool {
        key.materials.iter().any(|m| self.is_material_revoked(m))
    }

    /// The issuer's key entry in the policy that governed `delegation`.
    pub fn issuer_at_issue<'a>(&self, delegation: &'a Entry) -> &'a KeyEntry {
        delegation
            .signer_key(0)
            .expect("a delegation is signed by a policy key")
    }

    /// Revoked by digest, through its issuer key, or through its delegate key (§6.3).
    pub fn is_delegation_revoked(&self, delegation: &Entry) -> bool {
        self.revoked_delegations.contains(delegation.digest())
            || self.is_key_revoked(&self.issuer_at_issue(delegation).key)
            || delegation
                .manifest
                .as_delegation()
                .is_some_and(|d| self.is_key_revoked(&d.delegate_key))
    }

    /// The approvals and rejections of `target`, in decision order.
    pub fn decisions(&self, target: &str) -> &[Arc<Entry>] {
        self.decisions.get(target).map_or(&[], Vec::as_slice)
    }

    pub fn is_durable(&self, digest: &str) -> bool {
        self.durability
            .as_ref()
            .is_some_and(|d| d.at.contains_key(digest))
    }

    /// Every durable artifact, in the order it became durable (§13.1).
    pub fn durable_order(&self) -> &[String] {
        self.durability.as_ref().map_or(&[], |d| &d.order)
    }

    /// The durable-order running digest over the first `count` durable artifacts.
    pub fn durable_run(&self, count: u64) -> Option<&str> {
        let runs = &self.durability.as_ref()?.runs;
        runs.get(usize::try_from(count).ok()?).map(String::as_str)
    }

    /// `resolveTree`: the complete tree of the artifact at `digest` (§18).
    pub fn resolve_tree(&self, digest: &str) -> Result<&Arc<Tree>> {
        let entry = self.find(digest)?;
        valid(
            entry.kind().is_content() || entry.kind() == Kind::Stage,
            "only content artifacts and stages have a tree",
        )?;
        entry.tree.as_ref().map_or_else(
            || err(Code::RefModeMismatch, "an artifact in log mode has no tree"),
            Ok,
        )
    }

    /// The paths a tree-mode stage changes relative to its base (§8.1).
    pub fn staged_paths<'a>(&'a self, stage: &'a Entry) -> Vec<&'a str> {
        let base = self.logged(&stage.as_stage().base_commit);
        changed_paths(base.tree.as_deref(), stage.tree.as_deref())
    }

    /// The entries a log artifact appended, or a log-mode stage proposes.
    pub fn appended<'a>(&'a self, entry: &'a Entry) -> Vec<&'a LogEntry> {
        match &entry.manifest.body {
            Body::Commit {
                content: Content::Log(entries),
                ..
            }
            | Body::Stage(Stage {
                content: Content::Log(entries),
                ..
            }) => entries.iter().collect(),
            Body::Promote(promote) if promote.mode() == RefMode::Log => promote
                .source_stages
                .iter()
                .flat_map(|stage| self.appended(self.logged(stage)))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The artifacts on a log ref from its first up to `entry`, each with the index of its first
    /// entry.
    pub fn log_chain<'a>(&'a self, entry: &'a Arc<Entry>) -> Vec<(&'a Arc<Entry>, u64)> {
        let mut chain = vec![entry];
        while let Some(parent) = chain[chain.len() - 1].manifest.parents().first() {
            chain.push(self.logged(parent));
        }
        let mut start = 0;
        chain
            .into_iter()
            .rev()
            .map(|entry| {
                let first = start;
                start += self.appended(entry).len() as u64;
                (entry, first)
            })
            .collect()
    }

    /// `logEntries` (§12.4).
    pub fn log_entries(&self, name: &str, start: u64, end: u64) -> Result<Vec<Value>> {
        let Some(head) = self.head(name) else {
            return err(Code::NotFound, format!("{name} is unknown or unborn"));
        };
        if self.mode_of(name) != RefMode::Log {
            return err(Code::RefModeMismatch, format!("{name} is a tree ref"));
        }
        if start > end || end > self.log_length(name) || end - start > 10_000 {
            return err(Code::InvalidManifest, "the entry range is out of bounds");
        }
        let mut out = Vec::new();
        for (entry, first) in self.log_chain(self.logged(head)) {
            for (index, item) in (first..).zip(self.appended(entry)) {
                if (start..end).contains(&index) {
                    let mut line = item.to_json();
                    line["index"] = index.into();
                    line["appendedBy"] = entry.digest().into();
                    out.push(line);
                }
            }
        }
        Ok(out)
    }

    /// Every record whose `targetDigests` contains `digest`, in log order (§11.4).
    pub fn annotations(&self, digest: &str, topic: Option<&str>) -> Vec<&Arc<Entry>> {
        self.entries
            .iter()
            .filter(|entry| {
                entry.manifest.as_record().is_some_and(|record| {
                    record.target_digests.iter().any(|d| d == digest)
                        && topic.is_none_or(|topic| record.topic == topic)
                })
            })
            .collect()
    }

    /// The attribution of a delegated artifact (§9.4).
    pub fn attribution(&self, entry: &Entry, with_claims: bool) -> Option<Value> {
        let digest = entry.delegation_digest()?;
        let delegation = self.logged(digest).manifest.as_delegation()?;
        let mut out = json!({
            "delegationDigest": digest,
            "issuerKeyId": delegation.issuer_key_id,
            "delegateKeyId": delegation.delegate_key_id,
        });
        if let Some(claims) = delegation.claims.as_ref().filter(|_| with_claims) {
            out["claims"] = Value::Object(claims.clone());
        }
        Some(out)
    }

    /// The state after the artifacts up to and including `seq`.
    pub fn at_seq(&self, seq: u64) -> Self {
        let mut state = Self::default();
        for entry in self.entries.iter().take_while(|e| e.seq <= seq) {
            state.apply(Arc::clone(entry));
        }
        state
    }

    /// `computeStateFingerprint` (§14.1).
    pub fn fingerprint(&self) -> Fingerprint {
        let durability = self
            .durability
            .as_ref()
            .expect("a verified log has an inception artifact");
        // Ref names are ASCII, so the map's byte order is UTF-16 code unit order.
        let refs: Vec<Value> = self
            .refs
            .iter()
            .map(|(name, state)| {
                let mut out = json!({"ref": name, "mode": state.mode.name()});
                if let Some(head) = &state.head {
                    out["head"] = head.as_str().into();
                }
                out
            })
            .collect();
        let refs_digest = fingerprint(&json!({
            "type": "bedstone.refs",
            "version": VERSION,
            "repoId": self.repo_id,
            "refs": refs,
        }));
        let durable_count = durability.order.len() as u64;
        let state_fingerprint = fingerprint(&json!({
            "type": "bedstone.state",
            "version": VERSION,
            "repoId": self.repo_id,
            "durableCount": durable_count,
            "durableOrderDigest": durability.run.0,
            "governanceDigest": durability.governance.0,
            "recordsDigest": durability.records.0,
            "refsDigest": refs_digest,
        }));
        Fingerprint {
            repo_id: self.repo_id.clone(),
            state_fingerprint,
            durable_count,
            durable_order_digest: durability.run.0.clone(),
            governance_digest: durability.governance.0.clone(),
            records_digest: durability.records.0.clone(),
            refs_digest,
        }
    }

    /// Applies an artifact that passed every check against this state (§7.10).
    pub(crate) fn apply(&mut self, entry: Arc<Entry>) {
        let manifest = Arc::clone(&entry.manifest);
        let digest = manifest.digest.as_str();
        if let Body::Inception {
            rp_id,
            allowed_origins,
            ..
        } = &manifest.body
        {
            self.repo_id = format!("bedstone:{digest}");
            self.rp = RelyingParty {
                rp_id: rp_id.clone(),
                allowed_origins: allowed_origins.clone(),
            };
            let run = RunningDigest::new("bedstone.durable-order", &self.repo_id);
            self.durability = Some(Durability {
                at: HashMap::new(),
                order: Vec::new(),
                runs: vec![run.0.clone()],
                run,
                governance: RunningDigest::new("bedstone.governance", &self.repo_id),
                records: RunningDigest::new("bedstone.records", &self.repo_id),
                waiting: Vec::new(),
            });
            self.move_head("main", RefMode::Tree, digest, 0);
        }
        self.index.insert(digest.to_owned(), self.entries.len());
        self.entries.push(Arc::clone(&entry));

        // The stages and targets that this artifact makes durable, before their closure.
        let mut pinned: HashSet<String> = HashSet::new();
        match &manifest.body {
            Body::Inception { policy, .. } | Body::Policy { policy } => {
                digest.clone_into(&mut self.active_policy_digest);
                for (name, mode) in &policy.ref_modes {
                    self.refs.entry(name.clone()).or_insert(RefState {
                        mode: *mode,
                        head: None,
                        log_length: 0,
                    });
                }
            }
            Body::Commit {
                reference,
                content,
                log_length,
                ..
            } => self.move_head(reference, content.mode(), digest, *log_length),
            Body::Promote(promote) => {
                let length = match promote.landing {
                    crate::manifest::Landing::Tree { .. } => 0,
                    crate::manifest::Landing::Log { length, .. } => length,
                };
                self.move_head(&promote.reference, promote.mode(), digest, length);
                for stage in &promote.source_stages {
                    self.promoted_by.insert(stage.clone(), digest.to_owned());
                    pinned.insert(stage.clone());
                }
                for stage in &promote.source_stages {
                    for source in &self.logged(stage).lineage.clone() {
                        if !self.promoted_by.contains_key(source) {
                            self.integrated_by
                                .entry(source.clone())
                                .or_insert_with(|| digest.to_owned());
                        }
                    }
                }
            }
            Body::Stage(_) | Body::Delegation(_) => {}
            Body::Approval { target_digest, .. } => {
                let decisions = self.decisions.entry(target_digest.clone()).or_default();
                let key = |e: &Entry| (e.signed_at(), e.digest().to_owned());
                let at = decisions.partition_point(|other| key(other) < key(&entry));
                decisions.insert(at, Arc::clone(&entry));
            }
            Body::Record(record) => {
                if let Some(series) = &record.series {
                    let lane = self
                        .lanes
                        .entry((record.topic.clone(), series.clone()))
                        .or_insert(Lane {
                            head: String::new(),
                            length: 0,
                        });
                    digest.clone_into(&mut lane.head);
                    lane.length += 1;
                }
                for pin in &entry.pins {
                    let pin = self.logged(pin);
                    let stage = pin.manifest.approval_target().unwrap_or(pin.digest());
                    pinned.insert(stage.to_owned());
                }
            }
            Body::Revocation {
                key_ids,
                delegations,
            } => {
                for id in key_ids {
                    let materials = entry.policy.keys[id].key.materials.iter().cloned();
                    self.revoked_materials.extend(materials);
                }
                self.revoked_delegations.extend(delegations.iter().cloned());
            }
        }
        self.extend_durability(&entry, pinned);
    }

    fn move_head(&mut self, name: &str, mode: RefMode, head: &str, log_length: u64) {
        let state = self.refs.entry(name.to_owned()).or_insert(RefState {
            mode,
            head: None,
            log_length: 0,
        });
        state.head = Some(head.to_owned());
        state.log_length = log_length;
    }

    /// Appends what `entry` made durable: stages, then approvals, then `entry` itself, then the
    /// ephemeral records that waited for the last of their stages (§13.1).
    fn extend_durability(&mut self, entry: &Arc<Entry>, mut stages: HashSet<String>) {
        for stage in stages.clone() {
            stages.extend(self.logged(&stage).lineage.iter().cloned());
        }
        stages.retain(|stage| !self.is_durable(stage));
        let in_log_order = |mut digests: Vec<String>| {
            digests.sort_by_key(|digest| self.index[digest]);
            digests
        };
        let approvals = stages
            .iter()
            .flat_map(|stage| self.decisions(stage))
            .map(|approval| approval.digest().to_owned())
            .collect();
        let mut fresh = in_log_order(stages.iter().cloned().collect());
        fresh.extend(in_log_order(approvals));
        let is_settled = |digest: &String| stages.contains(digest) || self.is_durable(digest);
        let durable = match &entry.manifest.body {
            Body::Stage(_) => false,
            Body::Approval { target_digest, .. } => self.is_durable(target_digest),
            Body::Record(record) if record.is_ephemeral => {
                record.target_digests.iter().all(is_settled)
            }
            _ => true,
        };
        fresh.extend(durable.then(|| entry.digest().to_owned()));
        let waiting = self.durability.iter().flat_map(|d| &d.waiting);
        let (settled, mut waiting): (Vec<_>, Vec<_>) = waiting.cloned().partition(|other| {
            let record = other.manifest.as_record();
            record.is_some_and(|record| record.target_digests.iter().all(is_settled))
        });
        fresh.extend(settled.iter().map(|other| other.digest().to_owned()));
        if entry.kind() == Kind::Record && !durable {
            waiting.push(Arc::clone(entry));
        }
        let records: HashSet<String> = fresh
            .iter()
            .filter(|digest| self.logged(digest).kind() == Kind::Record)
            .cloned()
            .collect();

        let durability = self
            .durability
            .as_mut()
            .expect("the inception artifact is applied first");
        durability.waiting = waiting;
        if matches!(
            entry.kind(),
            Kind::Policy | Kind::Delegation | Kind::Revocation
        ) {
            durability.governance.push(entry.digest());
        }
        for digest in fresh {
            if records.contains(&digest) {
                durability.records.push(&digest);
            }
            durability.run.push(&digest);
            durability.runs.push(durability.run.0.clone());
            durability.at.insert(digest.clone(), entry.seq);
            durability.order.push(digest);
        }
    }
}

/// The paths added, removed, or changed between two trees, in UTF-16 code unit order.
pub fn changed_paths<'a>(before: Option<&'a Tree>, after: Option<&'a Tree>) -> Vec<&'a str> {
    let entry = |tree: Option<&'a Tree>, path: &str| tree.and_then(|t| t.get(path));
    let mut paths: Vec<&str> = before.map(sorted_paths).unwrap_or_default();
    paths.extend(
        after
            .map(sorted_paths)
            .unwrap_or_default()
            .into_iter()
            .filter(|path| entry(before, path).is_none()),
    );
    paths.retain(|path| entry(before, path) != entry(after, path));
    paths.sort_by(|a, b| utf16_cmp(a, b));
    paths
}
