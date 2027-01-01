//! Key entries and policies (§3.2, §4).

use std::collections::{BTreeMap, HashSet};

use serde_json::Value;

use crate::crypto::{KeyType, Profile, PublicKey, decode_b64u};
use crate::error::{Code, Result, err, valid};
use crate::fields::{
    Fields, covers, distinct_strings, is_ascending, is_digest, is_key_id, is_opaque,
    is_path_prefix, is_ref_name, is_repo_id, is_symbol,
};
use crate::jcs::sha256_hex;
use crate::json::MAX_SAFE_INTEGER;
use crate::manifest::{Kind, RefMode};
use crate::webauthn::is_origin_for;

pub const MAX_TTL_MS: u64 = 31_536_000_000;
const MAX_QUORUM: u64 = 64;
/// The name checkpoints go by in `allowedKeyTypesByKind`.
pub const CHECKPOINT: &str = "checkpoint";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Promoter,
    Steward,
    Contributor,
    Stage,
    Observer,
    Approver,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Promoter => "promoter",
            Self::Steward => "steward",
            Self::Contributor => "contributor",
            Self::Stage => "stage",
            Self::Observer => "observer",
            Self::Approver => "approver",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [
            Self::Promoter,
            Self::Steward,
            Self::Contributor,
            Self::Stage,
            Self::Observer,
            Self::Approver,
        ]
        .into_iter()
        .find(|role| role.name() == name)
    }
}

/// The key material of a policy key or a delegate key.
#[derive(Clone, Debug)]
pub struct Key {
    pub public: PublicKey,
    pub companion: Option<PublicKey>,
    pub credential_id: Option<String>,
    pub profile: Profile,
    /// The materials of the key's components (§3.2).
    pub materials: Vec<String>,
    /// `<profile>:<hex>` (§3.2).
    pub fingerprint: String,
}

fn public_key(fields: &mut Fields<'_>) -> Result<PublicKey> {
    let key_type = fields.text("type", |t| KeyType::parse(t).is_some())?;
    let key_type = KeyType::parse(&key_type).expect("checked by the grammar");
    let encoded = fields.text("publicKey", |_| true)?;
    match decode_b64u(&encoded).and_then(|bytes| PublicKey::new(key_type, bytes)) {
        Some(key) => Ok(key),
        None => err(
            Code::InvalidManifest,
            format!("publicKey is not a valid {} key", key_type.name()),
        ),
    }
}

pub fn is_credential_id(text: &str) -> bool {
    (1..=1024).contains(&text.len()) && decode_b64u(text).is_some()
}

impl Key {
    /// Reads `type`, `publicKey`, `companion`, and `credentialId`.
    fn read(fields: &mut Fields<'_>) -> Result<Self> {
        let public = public_key(fields)?;
        let credential_id = fields.opt_text("credentialId", is_credential_id)?;
        valid(
            credential_id.is_none() || public.key_type() == KeyType::WebauthnEs256,
            "only a webauthn-es256 key has a credentialId",
        )?;
        let companion = match fields.get("companion") {
            None => None,
            Some(value) => {
                let mut fields = Fields::new(value, "companion")?;
                let key = public_key(&mut fields)?;
                fields.finish()?;
                Some(key)
            }
        };
        valid(
            companion.as_ref().is_none_or(|c| {
                c.key_type() == KeyType::MlDsa65 && public.key_type().is_classical()
            }),
            "a hybrid key pairs a classical key with an ml-dsa-65 companion",
        )?;
        let profile = Profile {
            primary: public.key_type(),
            hybrid: companion.is_some(),
        };
        let components = || [Some(&public), companion.as_ref()].into_iter().flatten();
        let bytes: Vec<u8> = components().flat_map(PublicKey::bytes).copied().collect();
        Ok(Self {
            materials: components().map(PublicKey::material).collect(),
            fingerprint: format!("{profile}:{}", sha256_hex(&bytes)),
            profile,
            credential_id,
            public,
            companion,
        })
    }

    /// A delegate key: type, public key, and companion only, and never WebAuthn (§5.11).
    pub fn parse_delegate(value: &Value) -> Result<Self> {
        let mut fields = Fields::new(value, "delegateKey")?;
        let key = Self::read(&mut fields)?;
        fields.finish()?;
        valid(
            key.profile.primary != KeyType::WebauthnEs256,
            "a delegate key is never webauthn-es256",
        )?;
        Ok(key)
    }
}

#[derive(Clone, Debug)]
pub struct KeyEntry {
    pub id: String,
    pub key: Key,
    pub roles: Vec<Role>,
    pub not_before: Option<u64>,
    pub not_after: Option<u64>,
    pub approval_scopes: Vec<String>,
}

impl KeyEntry {
    fn parse(id: &str, value: &Value) -> Result<Self> {
        let mut fields = Fields::new(value, "key entry")?;
        fields.literal("id", id)?;
        let key = Key::read(&mut fields)?;
        let entry = Self {
            id: id.to_owned(),
            key,
            roles: roles(fields.need("roles")?)?,
            not_before: fields.opt_integer("notBefore", 0, MAX_SAFE_INTEGER)?,
            not_after: fields.opt_integer("notAfter", 0, MAX_SAFE_INTEGER)?,
            approval_scopes: fields
                .opt_set("approvalScopes", 0, 256, is_symbol)?
                .unwrap_or_default(),
        };
        fields.finish()?;
        valid(
            !matches!((entry.not_before, entry.not_after), (Some(a), Some(b)) if a > b),
            "notBefore exceeds notAfter",
        )?;
        Ok(entry)
    }

    pub fn in_window(&self, at: u64) -> bool {
        self.not_before.is_none_or(|t| t <= at) && self.not_after.is_none_or(|t| at <= t)
    }

    pub fn holds_any(&self, roles: &[Role]) -> bool {
        self.roles.iter().any(|role| roles.contains(role))
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.approval_scopes.iter().any(|s| s == scope)
    }
}

impl Key {
    /// Whether the two keys have a component in common, whatever profile each has (§3.2).
    pub fn shares_material(&self, other: &Self) -> bool {
        self.materials.iter().any(|m| other.materials.contains(m))
    }
}

/// An array of distinct roles, which may be empty.
fn roles(value: &Value) -> Result<Vec<Role>> {
    value
        .as_array()
        .and_then(|items| distinct_strings(items, |name| Role::parse(name).is_some()))
        .map(|names| names.iter().filter_map(|name| Role::parse(name)).collect())
        .map_or_else(
            || err(Code::InvalidManifest, "not an array of distinct roles"),
            Ok,
        )
}

fn opt_roles(fields: &mut Fields<'_>, name: &'static str) -> Result<Option<Vec<Role>>> {
    fields.get(name).map(roles).transpose()
}

fn role_map(
    fields: &mut Fields<'_>,
    name: &'static str,
    check: impl Fn(&str) -> bool,
) -> Result<BTreeMap<String, Vec<Role>>> {
    fields
        .opt_map(name, 256, check)?
        .into_iter()
        .flatten()
        .map(|(name, value)| Ok((name.clone(), roles(value)?)))
        .collect()
}

fn profiles(value: &Value) -> Result<Vec<Profile>> {
    value
        .as_array()
        .filter(|items| !items.is_empty())
        .and_then(|items| distinct_strings(items, |name| Profile::parse(name).is_some()))
        .map(|names| names.iter().filter_map(|n| Profile::parse(n)).collect())
        .map_or_else(
            || {
                err(
                    Code::InvalidManifest,
                    "not a non-empty array of distinct key profiles",
                )
            },
            Ok,
        )
}

#[derive(Clone, Debug)]
pub struct Quorum {
    pub k: u64,
    pub roles: Vec<Role>,
    pub distinct_from_author: bool,
}

impl Quorum {
    fn parse(value: &Value) -> Result<Self> {
        let mut fields = Fields::new(value, "quorum")?;
        let quorum = Self {
            k: fields.integer("k", 1, MAX_QUORUM)?,
            roles: opt_roles(&mut fields, "roles")?.unwrap_or_else(|| vec![Role::Promoter]),
            distinct_from_author: fields.opt_boolean("distinctFromAuthor")?.unwrap_or(false),
        };
        fields.finish()?;
        valid(!quorum.roles.is_empty(), "a quorum names at least one role")?;
        Ok(quorum)
    }
}

/// An approval gate as the policy writes it (§8.1).
#[derive(Clone, Debug)]
pub struct Gate {
    pub scope: String,
    pub k: u64,
    pub roles: Vec<Role>,
    pub refs: Option<Vec<String>>,
    /// Narrows the gate to stages that change a path under one of these.
    pub path_prefixes: Option<Vec<String>>,
    pub require_webauthn: bool,
    pub device_bound_only: bool,
    pub distinct_from_author: Option<bool>,
}

impl Gate {
    fn parse(value: &Value) -> Result<Self> {
        let mut fields = Fields::new(value, "approval gate")?;
        let gate = Self {
            scope: fields.text("scope", is_symbol)?,
            k: fields.integer("k", 1, MAX_QUORUM)?,
            roles: opt_roles(&mut fields, "roles")?
                .unwrap_or_else(|| vec![Role::Approver, Role::Promoter]),
            refs: fields.opt_set("refs", 1, 256, is_ref_name)?,
            path_prefixes: fields.opt_set("pathPrefixes", 1, 256, is_path_prefix)?,
            require_webauthn: fields.opt_boolean("requireWebAuthn")?.unwrap_or(false),
            device_bound_only: fields.opt_boolean("deviceBoundOnly")?.unwrap_or(false),
            distinct_from_author: fields.opt_boolean("distinctFromAuthor")?,
        };
        fields.finish()?;
        valid(
            gate.path_prefixes.as_deref().is_none_or(is_ascending),
            "pathPrefixes is not in order",
        )?;
        Ok(gate)
    }

    /// Whether the gate applies to a tree-mode stage on its ref that changes `paths` (§8.1).
    pub fn touches(&self, paths: &[&str]) -> bool {
        self.path_prefixes.as_ref().is_none_or(|prefixes| {
            paths
                .iter()
                .any(|path| prefixes.iter().any(|prefix| covers(prefix, path)))
        })
    }
}

#[derive(Clone, Debug)]
pub struct PathRule {
    pub prefix: String,
    pub allowed_roles: Vec<Role>,
}

#[derive(Clone, Debug)]
pub struct CheckpointPolicy {
    pub key_ids: Vec<String>,
    pub k: u64,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub keys: BTreeMap<String, KeyEntry>,
    pub promotion_quorum: Quorum,
    pub policy_quorum: Quorum,
    pub emergency_revocation: Option<Quorum>,
    pub protected_refs: Vec<String>,
    pub commit_roles_by_ref: BTreeMap<String, Vec<Role>>,
    pub path_rules: Vec<PathRule>,
    pub kind_roles: BTreeMap<String, Vec<Role>>,
    pub topic_roles: BTreeMap<String, Vec<Role>>,
    pub pin_roles: Vec<Role>,
    /// The effective list: all nine profiles when the policy names none.
    pub allowed_key_types: Vec<Profile>,
    pub allowed_key_types_by_kind: Option<BTreeMap<String, Vec<Profile>>>,
    pub device_bound_only: bool,
    pub approval_gates: Vec<Gate>,
    pub approval_gate_executor_roles: Option<Vec<Role>>,
    pub checkpoint_policy: Option<CheckpointPolicy>,
    pub ref_modes: BTreeMap<String, RefMode>,
    pub max_delegation_ttl_ms: u64,
    /// Replaces the origins of the inception artifact (§3.6).
    pub allowed_origins: Option<Vec<String>>,
    /// The policy this one says it was copied from, as written (§4.8).
    pub policy_source: Option<Value>,
}

impl Policy {
    /// Parses a policy and checks its static validity at `signed_at` (§4.7).
    pub fn parse(value: &Value, signed_at: u64) -> Result<Self> {
        let mut fields = Fields::new(value, "policy")?;
        let keys = match fields.need("keys")? {
            Value::Object(map) if (1..=256).contains(&map.len()) => map
                .iter()
                .map(|(id, value)| {
                    valid(is_key_id(id), "a policy key has a malformed ID")?;
                    Ok((id.clone(), KeyEntry::parse(id, value)?))
                })
                .collect::<Result<BTreeMap<_, _>>>()?,
            _ => {
                return err(
                    Code::InvalidManifest,
                    "policy.keys is not an object of 1 to 256 keys",
                );
            }
        };
        let mut materials = HashSet::new();
        valid(
            keys.values()
                .flat_map(|entry| &entry.key.materials)
                .all(|material| materials.insert(material)),
            "two policy keys share a material",
        )?;

        let promotion_quorum = Quorum::parse(fields.need("promotionQuorum")?)?;
        let policy_quorum = match fields.get("policyQuorum") {
            Some(value) => Quorum::parse(value)?,
            None => promotion_quorum.clone(),
        };
        let emergency_revocation = match fields.get("emergencyRevocation") {
            None => None,
            Some(value) => {
                let mut fields = Fields::new(value, "emergencyRevocation")?;
                let quorum = Quorum {
                    k: fields.integer("k", 1, MAX_QUORUM)?,
                    roles: roles(fields.need("roles")?)?,
                    distinct_from_author: false,
                };
                fields.finish()?;
                valid(!quorum.roles.is_empty(), "emergencyRevocation has no role")?;
                Some(quorum)
            }
        };
        let path_rules = fields
            .opt_array("pathRules", 0, 256)?
            .unwrap_or_default()
            .iter()
            .map(|value| {
                let mut fields = Fields::new(value, "path rule")?;
                let rule = PathRule {
                    prefix: fields.text("prefix", is_path_prefix)?,
                    allowed_roles: roles(fields.need("allowedRoles")?)?,
                };
                fields.finish()?;
                Ok(rule)
            })
            .collect::<Result<_>>()?;
        let allowed_key_types = match fields.get("allowedKeyTypes") {
            Some(value) => profiles(value)?,
            None => Profile::all(),
        };
        let by_kind_name = |name: &str| name == CHECKPOINT || Kind::parse(name).is_some();
        let allowed_key_types_by_kind = fields
            .opt_map("allowedKeyTypesByKind", 10, by_kind_name)?
            .map(|map| {
                map.iter()
                    .map(|(kind, value)| {
                        let list = profiles(value)?;
                        valid(
                            list.iter().all(|p| allowed_key_types.contains(p)),
                            "allowedKeyTypesByKind widens allowedKeyTypes",
                        )?;
                        Ok((kind.clone(), list))
                    })
                    .collect::<Result<_>>()
            })
            .transpose()?;
        let checkpoint_policy = match fields.get("checkpointPolicy") {
            None => None,
            Some(value) => {
                let mut fields = Fields::new(value, "checkpointPolicy")?;
                let policy = CheckpointPolicy {
                    key_ids: fields.set("keyIds", 1, 256, |id| keys.contains_key(id))?,
                    k: fields.opt_integer("k", 1, MAX_QUORUM)?.unwrap_or(1),
                };
                fields.finish()?;
                Some(policy)
            }
        };
        let ref_modes = fields
            .opt_map("refModes", 256, is_ref_name)?
            .into_iter()
            .flatten()
            .map(
                |(name, value)| match value.as_str().and_then(RefMode::parse) {
                    Some(mode) if name != "main" || mode == RefMode::Tree => {
                        Ok((name.clone(), mode))
                    }
                    _ => err(Code::InvalidManifest, "refModes has an invalid mode"),
                },
            )
            .collect::<Result<_>>()?;
        let policy_source = fields.get("policySource");
        if let Some(value) = policy_source {
            let mut fields = Fields::new(value, "policySource")?;
            fields.text("repoId", is_repo_id)?;
            fields.text("artifactDigest", is_digest)?;
            fields.opt_text("profile", is_opaque)?;
            fields.finish()?;
        }
        let operational =
            |name: &str| matches!(name, "stage" | "approval" | "record" | "delegation");
        let policy = Self {
            emergency_revocation,
            protected_refs: fields
                .opt_set("protectedRefs", 0, 256, is_ref_name)?
                .unwrap_or_default(),
            commit_roles_by_ref: role_map(&mut fields, "commitRolesByRef", is_ref_name)?,
            path_rules,
            kind_roles: role_map(&mut fields, "kindRoles", operational)?,
            topic_roles: role_map(&mut fields, "topicRoles", is_symbol)?,
            pin_roles: opt_roles(&mut fields, "pinRoles")?
                .unwrap_or_else(|| promotion_quorum.roles.clone()),
            allowed_key_types,
            allowed_key_types_by_kind,
            device_bound_only: fields.opt_boolean("deviceBoundOnly")?.unwrap_or(false),
            approval_gates: fields
                .opt_array("approvalGates", 0, 128)?
                .unwrap_or_default()
                .iter()
                .map(Gate::parse)
                .collect::<Result<_>>()?,
            approval_gate_executor_roles: opt_roles(&mut fields, "approvalGateExecutorRoles")?,
            checkpoint_policy,
            ref_modes,
            max_delegation_ttl_ms: fields
                .opt_integer("maxDelegationTtlMs", 1, MAX_TTL_MS)?
                .unwrap_or(MAX_TTL_MS),
            allowed_origins: fields.opt_set("allowedOrigins", 1, usize::MAX, |_| true)?,
            policy_source: policy_source.cloned(),
            keys,
            promotion_quorum,
            policy_quorum,
        };
        fields.finish()?;
        valid(
            policy.approval_gates.iter().enumerate().all(|(i, a)| {
                policy.approval_gates[..i]
                    .iter()
                    .all(|b| !policy.overlap(a, b))
            }),
            "two gates with the same scope and paths apply to a common ref",
        )?;
        valid(
            policy
                .thresholds(signed_at, |_| false)
                .iter()
                .all(Threshold::is_met),
            "the policy cannot satisfy one of its own quorums or gates",
        )?;
        Ok(policy)
    }

    fn overlap(&self, a: &Gate, b: &Gate) -> bool {
        a.scope == b.scope
            && a.path_prefixes == b.path_prefixes
            && match (&a.refs, &b.refs) {
                (None, None) => true,
                (Some(a), Some(b)) => a.iter().any(|name| b.contains(name)),
                (Some(named), None) | (None, Some(named)) => {
                    named.iter().any(|name| self.is_protected(name))
                }
            }
    }

    pub fn is_protected(&self, name: &str) -> bool {
        name == "main" || self.protected_refs.iter().any(|r| r == name)
    }

    /// Whether `profile` may sign `kind`, which is an artifact kind or `checkpoint` (§4.4).
    pub fn allows(&self, profile: Profile, kind: &str) -> bool {
        self.allowed_key_types_by_kind
            .as_ref()
            .and_then(|map| map.get(kind))
            .unwrap_or(&self.allowed_key_types)
            .contains(&profile)
    }

    /// The roles that may sign `stage`, `approval`, `record`, or `delegation` (§4.3).
    pub fn operational_roles(&self, kind: Kind) -> &[Role] {
        if let Some(roles) = self.kind_roles.get(kind.name()) {
            return roles;
        }
        match kind {
            Kind::Stage => &[
                Role::Stage,
                Role::Contributor,
                Role::Steward,
                Role::Promoter,
            ],
            Kind::Approval => &[Role::Approver, Role::Promoter],
            Kind::Record => &[
                Role::Contributor,
                Role::Steward,
                Role::Promoter,
                Role::Observer,
            ],
            Kind::Delegation => &[Role::Steward, Role::Promoter],
            _ => &[],
        }
    }

    pub fn record_roles(&self, topic: &str) -> &[Role] {
        self.topic_roles
            .get(topic)
            .map_or_else(|| self.operational_roles(Kind::Record), Vec::as_slice)
    }

    /// The roles that may commit directly to `name`, and how many signers that takes.
    pub fn commit_rule(&self, name: &str) -> (&[Role], u64) {
        let protected = self.is_protected(name);
        let roles = match self.commit_roles_by_ref.get(name) {
            Some(roles) => roles.as_slice(),
            None if protected => &self.promotion_quorum.roles,
            None => &[Role::Promoter, Role::Steward, Role::Contributor],
        };
        (
            roles,
            if protected {
                self.promotion_quorum.k
            } else {
                1
            },
        )
    }

    /// Whether every origin the policy lists is valid for `rp_id` (§5.2).
    pub fn origins_fit(&self, rp_id: &str) -> bool {
        let mut origins = self.allowed_origins.iter().flatten();
        origins.all(|origin| is_origin_for(origin, rp_id))
    }

    /// The gates that apply to the ref `name`, whatever their paths, in policy order (§8.1).
    pub fn gates_for<'a>(&'a self, name: &str) -> Vec<&'a Gate> {
        self.approval_gates
            .iter()
            .filter(|gate| match &gate.refs {
                Some(refs) => refs.iter().any(|r| r == name),
                None => self.is_protected(name),
            })
            .collect()
    }

    /// Whether `entry` satisfies every path rule that covers one of `changed` (§7.8 step 2).
    pub fn paths_allowed(&self, entry: &KeyEntry, changed: &[&str]) -> bool {
        self.path_rules.iter().all(|rule| {
            entry.holds_any(&rule.allowed_roles)
                || !changed.iter().any(|path| covers(&rule.prefix, path))
        })
    }

    /// The counts of §4.7 at `at`, leaving out the keys that `excluded` names. The order is fixed.
    pub fn thresholds(&self, at: u64, excluded: impl Fn(&KeyEntry) -> bool) -> Vec<Threshold> {
        let count = |k: u64, kind: &str, holds: &dyn Fn(&KeyEntry) -> bool| {
            let eligible = self.keys.values().filter(|entry| {
                self.allows(entry.key.profile, kind)
                    && entry.in_window(at)
                    && holds(entry)
                    && !excluded(entry)
            });
            Threshold {
                required: k,
                available: eligible.count() as u64,
            }
        };
        let quorum = |quorum: &Quorum, kind| count(quorum.k, kind, &|e| e.holds_any(&quorum.roles));
        let mut out = vec![
            quorum(&self.policy_quorum, "policy"),
            quorum(&self.policy_quorum, "revocation"),
            quorum(&self.promotion_quorum, "promote"),
        ];
        for gate in &self.approval_gates {
            let webauthn =
                gate.require_webauthn || gate.device_bound_only || self.device_bound_only;
            out.push(count(gate.k, "approval", &|entry| {
                entry.holds_any(&gate.roles)
                    && entry.holds_any(self.operational_roles(Kind::Approval))
                    && entry.has_scope(&gate.scope)
                    && (!webauthn || entry.key.profile.primary == KeyType::WebauthnEs256)
            }));
        }
        if let Some(policy) = &self.checkpoint_policy {
            out.push(count(policy.k, CHECKPOINT, &|entry| {
                policy.key_ids.contains(&entry.id)
            }));
        }
        if let Some(emergency) = &self.emergency_revocation {
            out.push(quorum(emergency, "revocation"));
        }
        out
    }
}

/// One count of §4.7: how many keys it needs, and how many could supply it.
#[derive(Clone, Copy, Debug)]
pub struct Threshold {
    pub required: u64,
    pub available: u64,
}

impl Threshold {
    pub fn is_met(&self) -> bool {
        self.available >= self.required
    }
}
